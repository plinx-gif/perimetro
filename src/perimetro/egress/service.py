"""Processo do controlador de egress: lê planos da fila e abre o nftables por plano."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from pydantic import ValidationError

from perimetro.core.keys import load_keyring
from perimetro.core.nonces import RedisNonceStore
from perimetro.core.queue import ACK_PREFIX, EGRESS_QUEUE, EgressMessage, decode
from perimetro.egress.controller import EgressError, handle_plan
from perimetro.worker.service import connect

log = logging.getLogger("perimetro.egress")


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    nonces = RedisNonceStore(client)
    log.info("controlador de egress pronto")
    while True:
        item = client.blpop([EGRESS_QUEUE], timeout=30)
        if item is None:
            continue
        try:
            msg = decode(item[1], EgressMessage)
            grant = handle_plan(msg.token, keyring, nonces)
        except (EgressError, ValidationError, ValueError) as exc:
            log.warning("plano recusado pelo egress: %s", type(exc).__name__)
            continue
        client.set(f"{ACK_PREFIX}{grant.job_id}", "1", ex=grant.timeout_seconds)
        log.info(
            "egress aberto: job %s, %d IP", grant.job_id, len(grant.ips_v4) + len(grant.ips_v6)
        )


if __name__ == "__main__":  # pragma: no cover
    main()
