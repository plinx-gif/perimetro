"""Agendamento de scans (fase 2, passo 2.2) contra PostgreSQL real."""

from __future__ import annotations

import secrets
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from perimetro.core.crypto import MasterKey
from perimetro.core.limits import MAX_SCANS_PER_DAY
from perimetro.db.admin import add_member, create_organization
from perimetro.db.session import Database
from perimetro.orchestrator.schedules import enqueue_due, next_after

from .conftest import DbEnv

MASTER = MasterKey("kek-1", secrets.token_bytes(32))
T0 = datetime(2026, 12, 1, 3, 0, tzinfo=UTC)


# --- Cálculo da próxima execução ----------------------------------------------------


def test_next_run_keeps_the_original_time() -> None:
    assert next_after(T0, "diario", T0 + timedelta(minutes=1)) == T0 + timedelta(days=1)
    assert next_after(T0, "semanal", T0 + timedelta(hours=2)) == T0 + timedelta(days=7)
    assert next_after(T0, "mensal", T0) == T0 + timedelta(days=30)


def test_missed_runs_are_skipped_not_replayed() -> None:
    # Orquestrador parado 10 dias e meio: uma só execução, a próxima no horário certo.
    now = T0 + timedelta(days=10, hours=12)
    nxt = next_after(T0, "diario", now)
    assert nxt == T0 + timedelta(days=11)
    assert nxt > now


# --- Fila a partir dos agendamentos -------------------------------------------------


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=6)
    database.open()
    yield database
    database.close()


class World:
    def __init__(self, db: Database, *, verified: bool = True) -> None:
        self.db = db
        self.user = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
        self.org = create_organization(db, MASTER, "Org", self.user)
        with db.tenant(self.org) as conn:
            row = conn.execute(
                "INSERT INTO perimetro.domains (org_id, name, token, status) "
                "VALUES (%s, 'agenda.pt', %s, %s) RETURNING id",
                (self.org, secrets.token_hex(16), "verified" if verified else "pending"),
            ).fetchone()
        assert row is not None
        self.domain = row["id"]

    def schedule(self, *, due: bool = True, enabled: bool = True) -> uuid.UUID:
        when = "now() - interval '1 minute'" if due else "now() + interval '1 hour'"
        with self.db.tenant(self.org) as conn:
            row = conn.execute(
                "INSERT INTO perimetro.scan_schedules "  # noqa: S608 - when é constante
                "(org_id, domain_id, hostnames, frequency, enabled, next_run, created_by) "
                f"VALUES (%s, %s, %s, 'diario', %s, {when}, %s) RETURNING id",
                (self.org, self.domain, ["www.agenda.pt"], enabled, self.user),
            ).fetchone()
        assert row is not None
        return uuid.UUID(str(row["id"]))

    def one(self, sql: str, *args: object) -> object:
        with self.db.tenant(self.org) as conn:
            row = conn.execute(sql, args).fetchone()
        assert row is not None
        return next(iter(row.values()))

    def jobs(self) -> int:
        return int(str(self.one("SELECT count(*) FROM perimetro.scan_jobs")))

    def result(self) -> str:
        return str(self.one("SELECT last_result FROM perimetro.scan_schedules"))


def test_due_schedule_becomes_a_queued_scan_once(db: Database) -> None:
    w = World(db)
    w.schedule()
    created = enqueue_due(db)
    assert w.jobs() == 1 and len(created) == 1
    with db.tenant(w.org) as conn:
        job = conn.execute(
            "SELECT status, requested_by, hostnames FROM perimetro.scan_jobs"
        ).fetchone()
        sched = conn.execute(
            "SELECT next_run > now() AS future, last_result FROM perimetro.scan_schedules"
        ).fetchone()
        audit = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log WHERE action = 'scan.agendado'"
        ).fetchone()
    assert job == {"status": "queued", "requested_by": w.user, "hostnames": ["www.agenda.pt"]}
    assert sched is not None and sched["future"] is True
    assert str(sched["last_result"]).startswith("scan ")
    assert audit == {"n": 1}
    assert enqueue_due(db) == [] and w.jobs() == 1  # já não está vencido


def test_two_orchestrators_never_create_the_same_scan(db: Database) -> None:
    worlds = [World(db) for _ in range(5)]
    for w in worlds:
        w.schedule()
    barrier = threading.Barrier(4)
    results: list[list[uuid.UUID]] = []

    def run() -> None:
        barrier.wait()
        results.append(enqueue_due(db))

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    created = [job for r in results for job in r]
    assert len(created) == len(set(created))
    assert all(w.jobs() == 1 for w in worlds)


def test_scheduler_waits_for_the_scan_quota_lock(db: Database, db_env: DbEnv) -> None:
    """O agendador toma o mesmo bloqueio que a API antes de contar os scans do dia.

    Sem ele, um scan agendado e um manual ao mesmo tempo contavam ambos abaixo do
    limite e passavam-no. Aqui o bloqueio fica preso noutra ligação (como uma API a
    meio de um pedido): o agendador tem de esperar e só cria o scan depois.
    """
    from perimetro.core.limits import SCAN_QUOTA_LOCK, scan_quota_key

    w = World(db)
    w.schedule()
    done = threading.Event()
    with psycopg.connect(db_env.app_dsn) as holder:
        holder.execute(SCAN_QUOTA_LOCK, (scan_quota_key(w.org),))
        thread = threading.Thread(target=lambda: (enqueue_due(db), done.set()))
        thread.start()
        assert not done.wait(1.5), "o agendador não esperou pelo bloqueio da quota"
        assert w.jobs() == 0
        holder.rollback()  # liberta o bloqueio, como no fim da transação da API
    thread.join(10)
    assert done.is_set() and w.jobs() == 1


@pytest.mark.parametrize("case", ["nao_verificado", "sem_papel", "viewer", "ativo", "limite"])
def test_schedule_respects_the_same_rules_as_a_manual_scan(db: Database, case: str) -> None:
    w = World(db, verified=case != "nao_verificado")
    if case == "sem_papel":
        with db.tenant(w.org) as conn:
            other = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
            add_member(db, w.org, other, "admin")
            conn.execute("DELETE FROM perimetro.memberships WHERE user_id = %s", (w.user,))
    if case == "viewer":
        with db.tenant(w.org) as conn:
            conn.execute(
                "UPDATE perimetro.memberships SET role = 'viewer' WHERE user_id = %s", (w.user,)
            )
    existing = 0
    if case in ("ativo", "limite"):
        n = 1 if case == "ativo" else MAX_SCANS_PER_DAY
        with db.tenant(w.org) as conn:
            for i in range(n):
                conn.execute(
                    "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
                    "VALUES (%s, %s, %s, %s)",
                    (w.org, w.domain, w.user, "queued" if case == "ativo" and i == 0 else "done"),
                )
        existing = n
    w.schedule()
    assert enqueue_due(db) == []
    assert w.jobs() == existing
    expected = {
        "nao_verificado": "domínio não verificado",
        "sem_papel": "quem agendou já não pode pedir scans",
        "viewer": "quem agendou já não pode pedir scans",
        "ativo": "já existe um scan ativo para este domínio",
        "limite": "limite diário de scans atingido",
    }[case]
    assert w.result() == expected
    # Mesmo saltado, avança: não fica a tentar em ciclo.
    assert w.one("SELECT next_run > now() FROM perimetro.scan_schedules") is True


def test_disabled_or_future_schedules_do_nothing(db: Database) -> None:
    a, b = World(db), World(db)
    a.schedule(enabled=False)
    b.schedule(due=False)
    enqueue_due(db)
    assert a.jobs() == 0 and b.jobs() == 0


def test_app_role_cannot_bypass_rls_on_schedules(db: Database) -> None:
    a, b = World(db), World(db)
    a.schedule(due=False)
    with db.tenant(b.org) as conn:
        assert conn.execute("SELECT count(*) AS n FROM perimetro.scan_schedules").fetchone() == {
            "n": 0
        }
        with pytest.raises(Exception, match="row-level security"):
            conn.execute(
                "INSERT INTO perimetro.scan_schedules "
                "(org_id, domain_id, hostnames, frequency, next_run, created_by) "
                "VALUES (%s, %s, %s, 'diario', now(), %s)",
                (a.org, a.domain, ["www.agenda.pt"], a.user),
            )
