"""Verificações de invariantes de segurança da base de dados.

A API corre :func:`assert_safe` no arranque e recusa iniciar se o papel ou o esquema
violarem o ADR 0005. Os testes correm as mesmas verificações.
"""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import tuple_row

TENANT_TABLES = frozenset(
    {
        "organizations",
        "memberships",
        "domains",
        "assets",
        "services",
        "findings",
        "scan_jobs",
        "audit_log",
        "users",
        "tenant_keys",
        "scan_steps",
    }
)


class UnsafeDatabaseError(RuntimeError):
    """O papel ou o esquema permitem contornar o isolamento entre tenants."""


def problems(conn: psycopg.Connection[Any]) -> list[str]:
    found: list[str] = []
    cur = conn.cursor(row_factory=tuple_row)
    row = cur.execute(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
        "FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    if row is None or any(row):
        found.append("o papel da aplicação tem privilégios elevados")
    owned = cur.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'perimetro' AND pg_get_userbyid(c.relowner) = current_user"
    ).fetchall()
    if owned:
        found.append(f"o papel da aplicação é dono de tabelas: {[r[0] for r in owned]}")
    tables = cur.execute(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'perimetro' AND c.relkind = 'r'"
    ).fetchall()
    present = {str(name) for name, _, _ in tables}
    missing = TENANT_TABLES - present
    if missing:
        found.append(f"tabelas em falta: {sorted(missing)}")
    for name, rls, forced in tables:
        if not (rls and forced):
            found.append(f"tabela sem RLS forçada: {name}")
    return found


def assert_safe(conn: psycopg.Connection[Any]) -> None:
    found = problems(conn)
    if found:
        raise UnsafeDatabaseError("; ".join(found))
