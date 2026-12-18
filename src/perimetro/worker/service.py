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
from typing import Any
from urllib.parse import urlsplit

import redis
from pydantic import ValidationError

from perimetro.core.keys import load_keyring
from perimetro.core.logs import setup_logging
from perimetro.core.manifest import Keyring
from perimetro.core.nonces import RedisNonceStore, RedisRevocationReader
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
from perimetro.core.reliable import ReliableQueue
from perimetro.orchestrator.resolution import DnsResolver, Resolver
from perimetro.scanners.runner import run
from perimetro.worker.execute import Runner, StepError, StepReport, WorkerRole, execute_step

log = logging.getLogger("perimetro.worker")
DEFAULT_MAX_TASKS = 50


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
    setup_logging()
    role = WorkerRole(os.environ["PERIMETRO_ROLE"])
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    resolver = DnsResolver([os.environ["PERIMETRO_RESOLVER"]])
    serve(
        client,
        role=role,
        keyring=keyring,
        resolver=resolver,
        runner=run,
        allow_lab=os.environ.get("PERIMETRO_ALLOW_LAB") == "1",
        max_tasks=int(os.environ.get("PERIMETRO_MAX_TASKS", str(DEFAULT_MAX_TASKS))),
        consumer=os.environ.get("PERIMETRO_CONSUMER") or None,
    )
    # Sai de propósito: o Compose recria o processo com /tmp (tmpfs) vazio e memória
    # limpa. Um worker comprometido por um alvo não sobrevive a N tarefas.
    log.info("limite de tarefas atingido; a reiniciar", extra={"papel": role.value})


def serve(  # noqa: PLR0913 - argumentos só por nome
    client: Any,
    *,
    role: WorkerRole,
    keyring: Keyring,
    resolver: Resolver,
    runner: Runner,
    allow_lab: bool = False,
    max_tasks: int = DEFAULT_MAX_TASKS,
    idle_polls: int | None = None,
    consumer: str | None = None,
    wait: float = 30,
) -> int:
    """Consome a fila do papel até ``max_tasks`` passos (aceites ou recusados).

    Primeiro retoma o passo que ficou a meio se o processo anterior morreu (ADR 0050).
    ``idle_polls`` limita as esperas sem mensagens (só para testes). Devolve o número de
    passos processados.
    """
    if not 1 <= max_tasks <= 10_000:
        raise ValueError("max_tasks fora do intervalo")
    name = consumer or role.value
    queue = ReliableQueue(client, role_queue(role.value), name)
    nonces = RedisNonceStore(client, owner=name)
    revocations = RedisRevocationReader(client)
    log.info("worker pronto", extra={"papel": role.value, "max_tasks": max_tasks})

    def handle(raw: bytes, *, resumed: bool) -> None:
        try:
            msg = decode(raw, StepMessage)
            report = execute_step(
                token=msg.token,
                tool=msg.tool,
                role=role,
                keyring=keyring,
                nonces=nonces,
                resolver=resolver,
                runner=runner,
                revocations=revocations,
                allow_lab=allow_lab,
                resumed=nonces.held_by_me if resumed else None,
            )
        except (StepError, ValidationError, ValueError) as exc:
            log.warning("passo recusado", extra={"erro": type(exc).__name__})
        else:
            client.rpush(RESULTS_QUEUE, encode(report_message(report)))
        # Só depois de o resultado estar no broker: se o processo morrer antes desta
        # linha, o passo é retomado no arranque seguinte.
        queue.done(raw)

    processed = 0
    for raw in queue.pending():
        log.warning("a retomar passo interrompido", extra={"papel": role.value})
        processed += 1
        handle(raw, resumed=True)
    idle = 0
    while processed < max_tasks:
        item = queue.take(timeout=wait)
        if item is None:
            idle += 1
            if idle_polls is not None and idle >= idle_polls:
                break
            continue
        processed += 1
        handle(item, resumed=False)
    return processed


if __name__ == "__main__":  # pragma: no cover
    main()
