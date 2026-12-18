"""Fixtures partilhadas.

Os testes de base de dados correm contra um PostgreSQL real, indicado por
``PERIMETRO_TEST_ADMIN_DSN`` (um superutilizador, só para criar a base de testes).
Sem essa variável são saltados, exceto se ``PERIMETRO_REQUIRE_DB=1`` (como no CI),
caso em que falham: no CI o isolamento entre tenants nunca pode ficar por testar.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass

import psycopg
import pytest
from psycopg import sql


@dataclass(frozen=True)
class DbEnv:
    admin_dsn: str
    owner_dsn: str
    app_dsn: str
    bff_dsn: str
    intel_dsn: str
    dbname: str


@pytest.fixture(scope="session")
def db_env() -> Iterator[DbEnv]:
    admin_dsn = os.environ.get("PERIMETRO_TEST_ADMIN_DSN")
    if not admin_dsn:
        if os.environ.get("PERIMETRO_REQUIRE_DB") == "1":
            pytest.fail("PERIMETRO_REQUIRE_DB=1 mas PERIMETRO_TEST_ADMIN_DSN não está definido")
        pytest.skip("sem PostgreSQL de testes (PERIMETRO_TEST_ADMIN_DSN)")

    from perimetro.db.bootstrap import APP_ROLE, BFF_ROLE, INTEL_ROLE, OWNER_ROLE, bootstrap
    from perimetro.db.migrate import migrate

    dbname = f"perimetro_test_{secrets.token_hex(4)}"
    owner_pw = secrets.token_urlsafe(24)
    app_pw = secrets.token_urlsafe(24)
    bff_pw = secrets.token_urlsafe(24)
    intel_pw = secrets.token_urlsafe(24)
    bootstrap(admin_dsn, dbname, owner_pw, app_pw, bff_pw, intel_pw)
    mk = psycopg.conninfo.make_conninfo
    env = DbEnv(
        admin_dsn=admin_dsn,
        owner_dsn=mk(admin_dsn, dbname=dbname, user=OWNER_ROLE, password=owner_pw),
        app_dsn=mk(admin_dsn, dbname=dbname, user=APP_ROLE, password=app_pw),
        bff_dsn=mk(admin_dsn, dbname=dbname, user=BFF_ROLE, password=bff_pw),
        intel_dsn=mk(admin_dsn, dbname=dbname, user=INTEL_ROLE, password=intel_pw),
        dbname=dbname,
    )
    migrate(env.owner_dsn)
    try:
        yield env
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(dbname))
            )


@pytest.fixture(autouse=True)
def _nmap_services(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sem o nmap instalado (CI, máquinas de desenvolvimento), os comandos do nmap usam a
    amostra do nmap-services em tests/fixtures (ADR 0049)."""
    from pathlib import Path

    from perimetro.scanners import commands

    if not commands.NMAP_SERVICES.exists():
        sample = Path(__file__).parent / "fixtures" / "nmap-services"
        monkeypatch.setattr(commands, "NMAP_SERVICES", sample)
