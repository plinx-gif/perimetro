"""Papel do BFF: só vê as sessões; nunca os dados dos tenants (ADR 0013)."""

from __future__ import annotations

import psycopg
import pytest

from .conftest import DbEnv


def test_bff_role_cannot_touch_tenant_schema(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.bff_dsn) as conn:
        row = conn.execute(
            "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles "
            "WHERE rolname = current_user"
        ).fetchone()
        assert row == (False, False, False, False)
        assert conn.execute(
            "SELECT has_schema_privilege('perimetro', 'USAGE'), "
            "has_schema_privilege('perimetro_bff', 'USAGE'), "
            "has_schema_privilege('perimetro_bff', 'CREATE')"
        ).fetchone() == (False, True, False)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM perimetro.findings")


def test_app_role_cannot_read_sessions(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.app_dsn) as conn:
        assert conn.execute("SELECT has_schema_privilege('perimetro_bff', 'USAGE')").fetchone() == (
            False,
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM perimetro_bff.sessions")


def test_session_table_constraints(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.bff_dsn) as conn:
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute(
                "INSERT INTO perimetro_bff.sessions (id_hash, payload, expires_at) "
                "VALUES (%s, %s, now() + interval '9 hours')",
                (b"x" * 32, b"y" * 64),
            )
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute(
                "INSERT INTO perimetro_bff.sessions (id_hash, payload, expires_at) "
                "VALUES (%s, %s, now() + interval '1 hour')",
                (b"short", b"y" * 64),
            )


def test_my_organizations_needs_user_context(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.app_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM perimetro.my_organizations()").fetchone() == (0,)
