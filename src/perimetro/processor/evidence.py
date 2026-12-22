"""Responde aos pedidos da API para ver a prova de um achado (ADR 0053).

A KEK continua só no processador. A API grava a chave pública de um par descartável;
aqui a prova é decifrada e selada para essa chave. Quem pediu, quando e que achado ficam
na auditoria na mesma transação: não há prova entregue sem registo.

Corre numa linha de execução própria, para um scan demorado não atrasar quem espera.
"""

from __future__ import annotations

import logging
import threading
import uuid

import psycopg
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from perimetro.core.crypto import CryptoError, Kek
from perimetro.core.evidence import MAX_PER_HOUR, seal_context
from perimetro.core.sealed import seal
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Conn, Database

log = logging.getLogger("perimetro.processor")

POLL_SECONDS = 0.5

# O papel é confirmado outra vez aqui: o processador não se fia só na API.
_REQUEST = """
SELECT r.finding_id, r.requested_by, r.recipient, f.evidence_enc,
       EXISTS (SELECT 1 FROM perimetro.memberships m
               WHERE m.org_id = r.org_id AND m.user_id = r.requested_by
                 AND m.role IN ('analyst', 'admin')) AS allowed,
       (SELECT count(*) FROM perimetro.evidence_requests x
        WHERE x.org_id = r.org_id AND x.created_at > now() - interval '1 hour'
          AND (x.created_at, x.id) <= (r.created_at, r.id)) AS recent
FROM perimetro.evidence_requests r
JOIN perimetro.findings f ON f.org_id = r.org_id AND f.id = r.finding_id
WHERE r.id = %s AND r.status = 'pendente' FOR UPDATE OF r SKIP LOCKED
"""


def _answer(conn: Conn, master: Kek, org: uuid.UUID, request: uuid.UUID) -> str | None:
    row = conn.execute(_REQUEST, (request,)).fetchone()
    if row is None:
        return None  # já respondido, ou o achado desapareceu
    finding = uuid.UUID(str(row["finding_id"]))
    blob, recipient = row["evidence_enc"], row["recipient"]
    sealed: bytes | None = None
    if not row["allowed"]:
        status = "recusada"
    elif int(str(row["recent"])) > MAX_PER_HOUR:
        status = "limite"
    elif not isinstance(blob, bytes) or not isinstance(recipient, bytes):
        status = "sem_prova"
    else:
        plain = tenant_cipher(conn, master, org).decrypt("evidence", finding, blob)
        sealed = seal(
            X25519PublicKey.from_public_bytes(recipient),
            seal_context(request, org, finding),
            plain,
        )
        status = "pronta"
    conn.execute(
        "UPDATE perimetro.evidence_requests SET status = %s, sealed = %s WHERE id = %s",
        (status, sealed, request),
    )
    if status != "sem_prova":
        action = "finding.prova_aberta" if status == "pronta" else "finding.prova_recusada"
        conn.execute(
            "INSERT INTO perimetro.audit_log (org_id, actor_user_id, action, target) "
            "VALUES (%s, %s, %s, %s)",
            (org, row["requested_by"], action, str(finding)),
        )
    return status


def answer_pending(db: Database, master: Kek) -> int:
    """Responde a todos os pedidos pendentes. Devolve quantos tratou."""
    with db.identity() as conn:
        pending = conn.execute("SELECT * FROM perimetro.pending_evidence_requests()").fetchall()
    done = 0
    for item in pending:
        org, request = uuid.UUID(str(item["org_id"])), uuid.UUID(str(item["request_id"]))
        try:
            with db.tenant(org) as conn:
                status = _answer(conn, master, org, request)
        except (CryptoError, ValueError) as exc:
            # Chave em rotação, KMS em baixo ou blob adulterado: a API responde já com erro
            # em vez de esperar até ao fim do prazo.
            log.error(  # noqa: TRY400 - sem traceback, como em service.py
                "falha ao abrir prova",
                extra={"pedido": str(request), "erro": type(exc).__name__},
            )
            status = "erro"
            with db.tenant(org) as conn:
                conn.execute(
                    "UPDATE perimetro.evidence_requests SET status = 'erro' "
                    "WHERE id = %s AND status = 'pendente'",
                    (request,),
                )
        done += status is not None
    return done


def serve_evidence(db: Database, master: Kek, stop: threading.Event) -> None:
    """Ciclo de consulta. Nenhum erro o termina: sem ele, o painel deixa de mostrar provas."""
    wait = POLL_SECONDS
    while not stop.wait(wait):
        try:
            answer_pending(db, master)
            wait = POLL_SECONDS
        except psycopg.Error as exc:
            log.warning("BD indisponível para provas", extra={"erro": type(exc).__name__})
            wait = 5.0
        except Exception as exc:  # noqa: BLE001 - última barreira, ver ADR 0025
            log.error(  # noqa: TRY400
                "erro inesperado nas provas", extra={"erro": type(exc).__name__}
            )
            wait = 5.0
