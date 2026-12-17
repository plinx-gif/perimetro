"""Processo do processador: consome a fila de resultados e grava na BD.

Corre na zona "core" (tem BD e KEK), só com o utilizador ``processor`` do broker de
scan, que apenas pode retirar mensagens de ``perimetro:results``. Não fala com os
workers nem com o egress.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import psycopg
from pydantic import ValidationError

from perimetro.core.config import db_dsn
from perimetro.core.crypto import CryptoError, MasterKey, load_master_key
from perimetro.core.keys import load_keyring
from perimetro.core.logs import setup_logging
from perimetro.core.manifest import Keyring
from perimetro.core.queue import RESULTS_QUEUE, ResultMessage, decode
from perimetro.db.session import Database
from perimetro.intel.store import DbIntel
from perimetro.processor.process import Intel, NoIntel, process_result
from perimetro.worker.service import connect

log = logging.getLogger("perimetro.processor")

RETRIES = 3


def handle_message(  # noqa: PLR0913 - argumentos só por nome
    db: Database,
    keyring: Keyring,
    master: MasterKey,
    raw: bytes | str,
    *,
    intel: Intel | None = None,
    sleep: Any = time.sleep,
) -> str:
    """Trata uma mensagem. Devolve o estado do passo, "invalida" ou "erro"."""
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
    log.error("resultado perdido: BD indisponível", extra={"job_id": message.job_id})
    return "erro"


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    setup_logging()
    client = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    keyring = load_keyring(Path(os.environ["PERIMETRO_KEYRING_DIR"]))
    master = load_master_key(
        os.environ.get("PERIMETRO_KEK_ID", "kek-1"), Path(os.environ["PERIMETRO_KEK_FILE"])
    )
    previous = os.environ.get("PERIMETRO_KEK_PREVIOUS_FILE")
    if previous:  # só durante uma rotação da KEK (ADR 0020)
        old = load_master_key(os.environ["PERIMETRO_KEK_PREVIOUS_ID"], Path(previous))
        master = replace(master, previous=old)
    # 3 ligações: a transação do tenant e a leitura dos feeds (KEV, EPSS) ao mesmo tempo.
    db = Database(db_dsn(), max_size=3)
    db.open()  # recusa arrancar se o papel ou o esquema violarem a ADR 0005
    # Feeds KEV e EPSS carregados pelo serviço intel (ADR 0033). Sem eles na BD, a
    # prioridade usa só CVSS e regras, como antes.
    intel = DbIntel(db.identity)
    log.info("processador pronto")
    while True:
        item = client.blpop([RESULTS_QUEUE], timeout=30)
        if item is not None:
            handle_message(db, keyring, master, item[1], intel=intel)


if __name__ == "__main__":  # pragma: no cover
    main()
