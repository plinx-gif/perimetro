"""Migração 0004: plano assinado guardado, passos por scan e scan_job_org()."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator

import psycopg
import pytest

from perimetro.db.session import Database

from .conftest import DbEnv


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _org_with_job(db: Database, status: str = "running") -> tuple[uuid.UUID, uuid.UUID]:
    org = uuid.uuid4()
    user = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
    with db.tenant(org) as conn:
        conn.execute("INSERT INTO perimetro.organizations (id, name) VALUES (%s, 'X')", (org,))
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, %s, %s) RETURNING id",
            (org, f"{secrets.token_hex(4)}.pt", secrets.token_hex(16)),
        ).fetchone()
        assert dom is not None
        job = conn.execute(
            "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status, "
            "manifest_token) VALUES (%s, %s, %s, %s, 'tok') RETURNING id",
            (org, dom["id"], user, status),
        ).fetchone()
    assert job is not None
    job_id = job["id"]
    assert isinstance(job_id, uuid.UUID)
    return org, job_id


def _job_org(db: Database, job: uuid.UUID) -> object:
    with db.identity() as conn:
        row = conn.execute("SELECT perimetro.scan_job_org(%s) AS org", (job,)).fetchone()
    assert row is not None
    return row["org"]


def test_scan_job_org_comes_from_db_without_tenant_context(db: Database) -> None:
    org, job = _org_with_job(db)
    assert _job_org(db, job) == org
    assert _job_org(db, uuid.uuid4()) is None


def test_scan_job_org_ignores_finished_jobs(db: Database) -> None:
    for status in ("done", "failed", "cancelled"):
        _, job = _org_with_job(db, status)
        assert _job_org(db, job) is None


def test_function_does_not_open_scan_jobs_to_the_app(db: Database) -> None:
    _org_with_job(db)
    with db.identity() as conn:
        assert conn.execute("SELECT count(*) AS n FROM perimetro.scan_jobs").fetchone() == {"n": 0}


def test_scan_step_is_unique_per_tool(db: Database) -> None:
    org, job = _org_with_job(db)
    sql = (
        "INSERT INTO perimetro.scan_steps (org_id, job_id, tool, status) VALUES (%s, %s, %s, 'ok')"
    )
    with db.tenant(org) as conn:
        conn.execute(sql, (org, job, "nmap"))
    with pytest.raises(psycopg.errors.UniqueViolation), db.tenant(org) as conn:
        conn.execute(sql, (org, job, "nmap"))


def test_scan_step_cannot_point_to_other_tenant_job(db: Database) -> None:
    org_a, _ = _org_with_job(db)
    _, job_b = _org_with_job(db)
    with pytest.raises(psycopg.errors.ForeignKeyViolation), db.tenant(org_a) as conn:
        conn.execute(
            "INSERT INTO perimetro.scan_steps (org_id, job_id, tool, status) "
            "VALUES (%s, %s, 'nmap', 'ok')",
            (org_a, job_b),
        )


def test_scan_steps_are_isolated_and_append_only(db: Database) -> None:
    org_a, job_a = _org_with_job(db)
    org_b, _ = _org_with_job(db)
    with db.tenant(org_a) as conn:
        conn.execute(
            "INSERT INTO perimetro.scan_steps (org_id, job_id, tool, status) "
            "VALUES (%s, %s, 'httpx', 'ok')",
            (org_a, job_a),
        )
    with db.tenant(org_b) as conn:
        assert conn.execute("SELECT count(*) AS n FROM perimetro.scan_steps").fetchone() == {"n": 0}
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(org_a) as conn:
        conn.execute("UPDATE perimetro.scan_steps SET status = 'falhou'")


def test_unknown_tool_and_long_token_are_rejected(db: Database) -> None:
    org, job = _org_with_job(db)
    with pytest.raises(psycopg.errors.CheckViolation), db.tenant(org) as conn:
        conn.execute(
            "INSERT INTO perimetro.scan_steps (org_id, job_id, tool, status) "
            "VALUES (%s, %s, 'naabu', 'ok')",
            (org, job),
        )
    with pytest.raises(psycopg.errors.CheckViolation), db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET manifest_token = %s WHERE id = %s", ("x" * 70000, job)
        )
