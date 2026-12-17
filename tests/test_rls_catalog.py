"""Catálogo de RLS: nenhuma tabela, presente ou futura, escapa ao isolamento (fase 6,
passo 6.5).

Os testes de test_db_rls.py provam o isolamento nas tabelas conhecidas. Estes leem o
catálogo do PostgreSQL depois de todas as migrações, por isso apanham uma tabela nova que
alguém crie sem RLS forçada, sem política, ou com uma política que não filtra pela
organização.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from .conftest import DbEnv

# Tabelas do esquema perimetro sem org_id, cada uma com o motivo.
NO_ORG_ID = {
    "organizations": "a própria organização: política por id = current_org()",
    "users": "identidade global; política própria (o utilizador e os membros da org)",
}


# Papéis dos serviços (e PUBLIC): toda a política que os abranja filtra pela organização.
SERVICE_ROLES = {"public", "perimetro_app", "perimetro_intel", "perimetro_bff"}


@pytest.fixture(scope="module")
def admin(db_env: DbEnv) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    dsn = psycopg.conninfo.make_conninfo(db_env.admin_dsn, dbname=db_env.dbname)
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        yield conn


def _tables(conn: psycopg.Connection[dict[str, Any]]) -> list[dict[str, Any]]:
    return conn.execute(
        "SELECT c.relname AS name, c.relrowsecurity AS rls, c.relforcerowsecurity AS forced, "
        "EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid "
        "        AND a.attname = 'org_id' AND NOT a.attisdropped) AS has_org "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'perimetro' AND c.relkind IN ('r', 'p') ORDER BY 1"
    ).fetchall()


def test_every_table_has_forced_rls(admin: psycopg.Connection[dict[str, Any]]) -> None:
    loose = [t["name"] for t in _tables(admin) if not (t["rls"] and t["forced"])]
    assert loose == []


def test_tables_without_org_id_are_known(admin: psycopg.Connection[dict[str, Any]]) -> None:
    without = {t["name"] for t in _tables(admin) if not t["has_org"]}
    assert without == set(NO_ORG_ID), "tabela sem org_id: justificar em NO_ORG_ID"


def test_app_policies_always_filter_by_organization(
    admin: psycopg.Connection[dict[str, Any]],
) -> None:
    """Cada tabela com org_id tem política para os serviços, e todas as políticas que os
    serviços apanham filtram pela organização corrente."""
    tenant = {t["name"] for t in _tables(admin) if t["has_org"]}
    policies = admin.execute(
        "SELECT tablename, policyname, roles::text[] AS roles, cmd, qual, with_check "
        "FROM pg_policies WHERE schemaname = 'perimetro'"
    ).fetchall()
    covered: set[str] = set()
    bad: list[str] = []
    for p in policies:
        if p["tablename"] not in tenant:
            continue
        if not (SERVICE_ROLES & set(p["roles"])):
            # Só o dono: alcançável apenas pelas funções SECURITY DEFINER das migrações.
            continue
        covered.add(p["tablename"])
        for clause in ("qual", "with_check"):
            text = p[clause]
            if text is not None and "current_org()" not in text:
                bad.append(f"{p['tablename']}.{p['policyname']} ({clause}: {text})")
    assert bad == []
    assert tenant - covered == set(), "tabela com org_id sem política para a aplicação"


def test_a_foreign_organization_sees_no_row_in_any_table(
    db_env: DbEnv, admin: psycopg.Connection[dict[str, Any]]
) -> None:
    """Com uma organização que não existe, a aplicação não vê nenhuma linha de nenhuma
    tabela com org_id, tenham elas as linhas que os outros testes lá deixaram."""
    names = [t["name"] for t in _tables(admin) if t["has_org"]]
    stranger = str(uuid.uuid4())
    with psycopg.connect(db_env.app_dsn, row_factory=dict_row) as conn:
        conn.execute("SELECT set_config('app.org_id', %s, false)", (stranger,))
        for name in names:
            query = sql.SQL("SELECT count(*) AS n FROM perimetro.{}").format(sql.Identifier(name))
            try:
                row = conn.execute(query).fetchone()
            except psycopg.errors.InsufficientPrivilege:
                conn.rollback()
                conn.execute("SELECT set_config('app.org_id', %s, false)", (stranger,))
                continue  # a aplicação nem pode ler a tabela
            assert row is not None and row["n"] == 0, name
