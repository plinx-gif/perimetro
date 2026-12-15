"""Agendamentos: transforma os vencidos em scans em fila, com as regras de um pedido manual.

Para cada agendamento vencido, numa transação da organização (RLS):

1. Bloqueia a linha (FOR UPDATE SKIP LOCKED) e confirma que continua vencida: dois
   orquestradores nunca criam o mesmo scan.
2. Avança ``next_run`` sempre, mesmo que o scan não seja criado: um agendamento que
   falha não fica a tentar em ciclo.
3. Só cria o scan se o domínio estiver verificado, se quem o agendou continuar a ser
   analyst ou admin, se não houver já um scan ativo e se o limite diário não estiver
   atingido. O motivo fica em ``last_result`` e na auditoria.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta

import psycopg

from perimetro.core.limits import MAX_SCANS_PER_DAY, SCAN_QUOTA_LOCK, scan_quota_key
from perimetro.db.session import Conn, Database

log = logging.getLogger("perimetro.orchestrator.schedules")

INTERVALS = {
    "diario": timedelta(days=1),
    "semanal": timedelta(days=7),
    "mensal": timedelta(days=30),
}


def next_after(previous: datetime, frequency: str, now: datetime) -> datetime:
    """Próxima execução: mantém o horário original; se ficou para trás (orquestrador
    parado), salta para o futuro em vez de disparar todos os atrasados."""
    step = INTERVALS[frequency]
    candidate = previous + step
    if candidate <= now:
        missed = (now - previous) // step
        candidate = previous + step * (missed + 1)
    return candidate


def _audit(conn: Conn, org: uuid.UUID, action: str, target: str, details: object) -> None:
    conn.execute(
        "INSERT INTO perimetro.audit_log (org_id, action, target, details) VALUES (%s, %s, %s, %s)",
        (org, action, target[:512], json.dumps(details, ensure_ascii=False)),
    )


def _decide(conn: Conn, org: uuid.UUID, row: dict[str, object]) -> str | None:
    """Motivo para não criar o scan, ou None se pode criar."""
    domain = conn.execute(
        "SELECT status FROM perimetro.domains WHERE id = %s", (row["domain_id"],)
    ).fetchone()
    if domain is None or domain["status"] != "verified":
        return "domínio não verificado"
    member = conn.execute(
        "SELECT role FROM perimetro.memberships WHERE org_id = %s AND user_id = %s",
        (org, row["created_by"]),
    ).fetchone()
    if member is None or member["role"] not in ("analyst", "admin"):
        return "quem agendou já não pode pedir scans"
    conn.execute(SCAN_QUOTA_LOCK, (scan_quota_key(org),))  # o mesmo da API
    recent = conn.execute(
        "SELECT count(*) AS n FROM perimetro.scan_jobs "
        "WHERE created_at > now() - interval '24 hours'"
    ).fetchone()
    if recent is not None and int(str(recent["n"])) >= MAX_SCANS_PER_DAY:
        return "limite diário de scans atingido"
    return None


def _enqueue_one(db: Database, schedule: uuid.UUID, org: uuid.UUID) -> uuid.UUID | None:
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT id, domain_id, hostnames, frequency, next_run, created_by, now() AS now "
            "FROM perimetro.scan_schedules WHERE id = %s AND enabled AND next_run <= now() "
            "FOR UPDATE SKIP LOCKED",
            (schedule,),
        ).fetchone()
        if row is None:  # outro orquestrador tratou dele, ou deixou de estar vencido
            return None
        now, previous = row["now"], row["next_run"]
        if not isinstance(now, datetime) or not isinstance(previous, datetime):
            raise TypeError("datas inesperadas na BD")
        nxt = next_after(previous, str(row["frequency"]), now)
        reason = _decide(conn, org, row)
        job: uuid.UUID | None = None
        if reason is None:
            try:
                with conn.transaction():
                    created = conn.execute(
                        "INSERT INTO perimetro.scan_jobs "
                        "(org_id, domain_id, requested_by, hostnames) "
                        "VALUES (%s, %s, %s, %s) RETURNING id",
                        (org, row["domain_id"], row["created_by"], row["hostnames"]),
                    ).fetchone()
                job = uuid.UUID(str(created["id"])) if created else None
            except psycopg.errors.UniqueViolation:
                reason = "já existe um scan ativo para este domínio"
        result = f"scan {job} criado" if job else str(reason)
        conn.execute(
            "UPDATE perimetro.scan_schedules SET next_run = %s, last_run = now(), "
            "last_result = %s WHERE id = %s",
            (nxt, result[:200], schedule),
        )
        _audit(
            conn,
            org,
            "scan.agendado" if job else "scan.agendado_saltado",
            str(job or schedule),
            {"agendamento": str(schedule), "resultado": result[:200]},
        )
    log.info("agendamento tratado", extra={"agendamento": str(schedule), "resultado": result})
    return job


def enqueue_due(db: Database, limit: int = 50) -> list[uuid.UUID]:
    """Trata os agendamentos vencidos. Devolve os scans criados."""
    with db.identity() as conn:
        due = conn.execute(
            "SELECT schedule_id, org_id FROM perimetro.due_schedules(%s)", (limit,)
        ).fetchall()
    created: list[uuid.UUID] = []
    for r in due:
        job = _enqueue_one(db, uuid.UUID(str(r["schedule_id"])), uuid.UUID(str(r["org_id"])))
        if job is not None:
            created.append(job)
    return created
