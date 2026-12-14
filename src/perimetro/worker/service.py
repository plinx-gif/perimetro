"""Processo do worker: consome a fila do seu papel e devolve relatórios.

Configuração por variáveis de ambiente (sem segredos em argumentos):

* ``PERIMETRO_ROLE``: ports | web | vuln
* ``PERIMETRO_BROKER_URL``: rediss/redis URL do broker de scan, com o utilizador do papel
* ``PERIMETRO_BROKER_PASSWORD_FILE``: ficheiro com a palavra-passe (Docker secret)
* ``PERIMETRO_KEYRING_DIR``: chaves públicas Ed25519 (``<key_id>.pub``, PEM)
* ``PERIMETRO_RESOLVER``: IP do resolver fixado da zona de scan
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

import redis
from pydantic import ValidationError

from perimetro.core.keys import load_keyring
from perimetro.core.nonces import RedisNonceStore
from perimetro.core.queue import (
    MAX_RESULT_BYTES,
    RESULTS_QUEUE,
    OutcomeMessage,
    ResultMessage,
    StepMessage,
    b64,
    decode,
    encode,
    role_queue,
)
from perimetro.orchestrator.resolution import DnsResolver
from perimetro.scanners.runner import run
from perimetro.worker.execute import StepError, StepReport, WorkerRole, execute_step

log = logging.getLogger("perimetro.worker")


def report_message(report: StepReport) -> ResultMessage:
    budget = MAX_RESULT_BYTES // 2
    outcomes: list[OutcomeMessage] = []
    for o in report.outcomes:
        stdout = None
        if o.result is not None:
            chunk = o.result.stdout[: max(0, budget)]
            budget -= len(chunk)
            stdout = b64(chunk)
        outcomes.append(
            OutcomeMessage(
                hostname=o.hostname,
                ip=o.ip,
                ran=o.ran,
                reason=o.reason,
                returncode=o.result.returncode if o.result else None,
                stdout_b64=stdout,
            )
        )
    return ResultMessage(
        job_id=report.job_id, org_id=report.org_id, tool=report.tool, outcomes=tuple(outcomes)
    )


def connect(url: str, password_file: Path) -> redis.Redis:
    """Liga ao broker de scan. ``url`` = redis://<utilizador>@<anfitrião>:<porta>/0."""
    parsed = urlsplit(url)
    if parsed.scheme != "redis" or not parsed.username or not parsed.hostname:
        raise ValueError("URL do broker inválido")
    client = redis.Redis(
        host=parsed.hostname,
        port=parsed.port or 6379,
        username=parsed.username,
        password=password_file.read_text("utf-8").strip(),
        socket_timeout=60,
        # Sem CLIENT SETINFO: a ACL de cada papel não permite esse comando.
        driver_info=None,
    )
    # O broker pode arrancar depois do serviço: espera até 30 s em vez de falhar logo.
    for attempt in range(30):
        try:
            client.ping()
            break
        except redis.ConnectionError:
            if attempt == 29:
                raise
            time.sleep(1)
    return client


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    role = WorkerRole(os.environ["PERIMETRO_ROLE"])
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    resolver = DnsResolver([os.environ["PERIMETRO_RESOLVER"]])
    nonces = RedisNonceStore(client)
    queue = role_queue(role.value)
    log.info("worker %s pronto", role.value)
    while True:
        item = client.blpop([queue], timeout=30)
        if item is None:
            continue
        try:
            msg = decode(item[1], StepMessage)
            report = execute_step(
                token=msg.token,
                tool=msg.tool,
                role=role,
                keyring=keyring,
                nonces=nonces,
                resolver=resolver,
                runner=run,
            )
        except (StepError, ValidationError, ValueError) as exc:
            log.warning("passo recusado: %s", type(exc).__name__)
            continue
        client.rpush(RESULTS_QUEUE, encode(report_message(report)))


if __name__ == "__main__":  # pragma: no cover
    main()
