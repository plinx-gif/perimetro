"""Processo do controlador de egress: lê planos da fila e abre o nftables por plano."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from perimetro.core.keys import load_keyring
from perimetro.core.logs import setup_logging
from perimetro.core.manifest import Keyring, NonceStore
from perimetro.core.nonces import RedisNonceStore, revoke
from perimetro.core.queue import ACK_PREFIX, EGRESS_QUEUE, EgressMessage, decode
from perimetro.egress.controller import (
    EgressError,
    WorkerAddresses,
    apply_batch,
    handle_plan,
    revoke_plan,
)
from perimetro.worker.service import connect

log = logging.getLogger("perimetro.egress")


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    setup_logging()
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    nonces = RedisNonceStore(client)
    # Prefixo próprio: os workers não conseguem pré-ocupar o limite por IP.
    cooldown = RedisNonceStore(client, prefix="perimetro:cooldown:")
    allow_lab = os.environ.get("PERIMETRO_ALLOW_LAB") == "1"
    workers = WorkerAddresses.parse(
        os.environ["PERIMETRO_WORKER_IPS"], os.environ.get("PERIMETRO_WORKER_IPS6", "")
    )
    log.info("controlador de egress pronto", extra={"lab": allow_lab, "ipv6": workers.ipv6})
    while True:
        item = client.blpop([EGRESS_QUEUE], timeout=30)
        if item is not None:
            process_message(
                client,
                item[1],
                keyring,
                nonces=nonces,
                cooldown=cooldown,
                allow_lab=allow_lab,
                workers=workers,
            )


def process_message(  # noqa: PLR0913 - argumentos só por nome
    client: Any,
    raw: bytes | str,
    keyring: Keyring,
    *,
    nonces: NonceStore,
    cooldown: NonceStore,
    allow_lab: bool,
    workers: WorkerAddresses,
    apply: Callable[[str], None] = apply_batch,
) -> str:
    """Trata uma mensagem da fila do egress. Devolve "granted", "revoked" ou "refused"."""
    try:
        msg = decode(raw, EgressMessage)
        if msg.action == "revoke":
            manifest = revoke_plan(
                msg.token,
                keyring,
                workers=workers,
                apply=apply,
                mark_revoked=lambda n, ttl: revoke(client, n, ttl),
            )
            log.warning("plano revogado", extra={"job_id": manifest.job_id})
            return "revoked"
        grant = handle_plan(
            msg.token,
            keyring,
            nonces,
            workers=workers,
            apply=apply,
            cooldown=cooldown,
            allow_lab=allow_lab,
        )
    except (EgressError, ValidationError, ValueError) as exc:
        log.warning("pedido recusado pelo egress", extra={"erro": type(exc).__name__})
        return "refused"
    ack = json.dumps({"refused_cooldown": list(grant.cooldown_refused)})
    client.set(f"{ACK_PREFIX}{grant.job_id}", ack, ex=grant.timeout_seconds)
    log.info(
        "egress aberto",
        extra={
            "job_id": grant.job_id,
            "pares": len(grant.pairs),
            "alvos": len(grant.targets),
            "ipv6_sem_rota": len(grant.skipped_v6),
            "recusados_24h": len(grant.cooldown_refused),
        },
    )
    return "granted"


if __name__ == "__main__":  # pragma: no cover
    main()
