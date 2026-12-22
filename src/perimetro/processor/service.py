"""Processo do processador: consome a fila de resultados e grava na BD.

Corre na zona "core" (tem BD e KEK), só com o utilizador ``processor`` do broker de
scan, que apenas pode retirar mensagens de ``perimetro:results``. Não fala com os
workers nem com o egress.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg
from pydantic import ValidationError

from perimetro.core.config import db_dsn
from perimetro.core.crypto import CryptoError, Kek, KmsUnavailableError
from perimetro.core.keys import load_keyring
from perimetro.core.logs import setup_logging
from perimetro.core.manifest import Keyring
from perimetro.core.queue import RESULTS_QUEUE, ResultMessage, decode
from perimetro.core.reliable import ReliableQueue
from perimetro.core.vault import kek_from_env
from perimetro.db.session import Database
from perimetro.intel.store import DbIntel
from perimetro.processor.evidence import serve_evidence
from perimetro.processor.process import Intel, NoIntel, process_result
from perimetro.worker.service import connect

log = logging.getLogger("perimetro.processor")

RETRIES = 3


def handle_message(  # noqa: PLR0913 - argumentos só por nome
    db: Database,
    keyring: Keyring,
    master: Kek,
    raw: bytes | str,
    *,
    intel: Intel | None = None,
    sleep: Any = time.sleep,
) -> str:
    """Trata uma mensagem. Devolve o estado do passo, "invalida", "erro" ou "adiado"
    (BD ou KMS indisponíveis: a mensagem volta à fila, ADR 0050)."""
    try:
        message = decode(raw, ResultMessage)
    except (ValidationError, ValueError):
        log.warning("mensagem de resultado inválida descartada")
        return "invalida"
    for attempt in range(1, RETRIES + 1):
        try:
            outcome = process_result(db, keyring, master, message, intel=intel or NoIntel())
        except psycopg.OperationalError:
            # BD indisponível: tenta de novo; o passo ainda não foi gravado (transação).
            log.warning("BD indisponível ao processar", extra={"tentativa": attempt})
            sleep(2**attempt)
            continue
        except KmsUnavailableError:
            # KMS sem resposta (ADR 0041): igual à BD em baixo, tenta de novo.
            log.warning("KMS indisponível ao processar", extra={"tentativa": attempt})
            sleep(2**attempt)
            continue
        except (CryptoError, psycopg.Error) as exc:
            # Sem traceback: mensagens do psycopg podem trazer valores das linhas.
            log.error(  # noqa: TRY400
                "falha ao processar resultado",
                extra={"job_id": message.job_id, "erro": type(exc).__name__},
            )
            return "erro"
        except Exception as exc:  # noqa: BLE001 - última barreira, ver ADR 0025
            # Um erro inesperado com uma mensagem não pode parar o processador, que
            # serve todas as organizações. A transação já foi desfeita; o scan acaba
            # marcado como falhado pelo fail_stale_scans.
            log.error(  # noqa: TRY400
                "erro inesperado ao processar resultado",
                extra={"job_id": message.job_id, "erro": type(exc).__name__},
            )
            return "erro"
        log.info(
            "resultado processado",
            extra={
                "job_id": message.job_id,
                "ferramenta": message.tool.value,
                "estado": outcome.status,
                "servicos": outcome.services,
                "achados": outcome.findings,
            },
        )
        return outcome.status
    log.error("BD ou KMS indisponível: resultado adiado", extra={"job_id": message.job_id})
    return "adiado"


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    setup_logging()
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    # KEK no ficheiro ou no KMS (ADR 0041); a anterior só durante uma rotação (ADR 0020).
    master = kek_from_env(os.environ)
    # 4 ligações: a transação do tenant e a leitura dos feeds (KEV, EPSS) ao mesmo tempo, e
    # os pedidos de provas do painel.
    db = Database(db_dsn(), max_size=4)
    db.open()  # recusa arrancar se o papel ou o esquema violarem a ADR 0005
    # Feeds KEV e EPSS carregados pelo serviço intel (ADR 0033). Sem eles na BD, a
    # prioridade usa só CVSS e regras, como antes.
    intel = DbIntel(db.identity)
    # Provas pedidas pelo painel (ADR 0053): só este processo as consegue decifrar.
    threading.Thread(
        target=serve_evidence, args=(db, master, threading.Event()), name="provas", daemon=True
    ).start()
    log.info("processador pronto")
    serve(
        ReliableQueue(client, RESULTS_QUEUE, os.environ.get("PERIMETRO_CONSUMER") or "processor"),
        lambda raw: handle_message(db, keyring, master, raw, intel=intel),
    )


def serve(
    queue: ReliableQueue,
    handle: Callable[[bytes], str],
    *,
    sleep: Callable[[float], None] = time.sleep,
    iterations: int | None = None,
) -> None:
    """Retoma o que ficou a meio e consome a fila (ADR 0050). Repetições não fazem mal:
    um passo já gravado é rejeitado (``scan_steps`` UNIQUE)."""
    for raw in queue.pending():
        log.warning("a retomar resultado interrompido")
        if handle(raw) == "adiado":
            queue.give_back()
            sleep(30)
            break
        queue.done(raw)
    done = 0
    while iterations is None or done < iterations:
        done += 1
        item = queue.take(timeout=30)
        if item is None:
            continue
        if handle(item) == "adiado":
            # Volta à cabeça da fila e espera: a BD ou o KMS ainda não respondem.
            queue.give_back()
            sleep(30)
            continue
        queue.done(item)


if __name__ == "__main__":  # pragma: no cover
    main()
