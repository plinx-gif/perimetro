"""Criação dos papéis e da base de dados (executado uma vez, por um superutilizador).

* ``perimetro_owner``: dono da base de dados e do esquema; só usado para migrações.
* ``perimetro_app``: papel da aplicação, sem SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE
  e sem posse de objetos (ADR 0005).
* ``perimetro_bff``: papel do BFF (ADR 0013). Só acede ao esquema ``perimetro_bff``
  (sessões); não tem qualquer privilégio sobre os dados dos tenants.
* ``perimetro_intel``: papel do serviço de threat intelligence (ADR 0033). É o único que
  escreve os feeds KEV e EPSS; nos dados dos tenants trabalha sob RLS. Sem palavra-passe
  fica NOLOGIN (existe só para as permissões das migrações).

Os nomes e palavras-passe passam por ``psycopg.sql`` (Identifier/Literal), nunca por
concatenação de texto.
"""

from __future__ import annotations

import re

import psycopg
from psycopg import sql

OWNER_ROLE = "perimetro_owner"
APP_ROLE = "perimetro_app"
BFF_ROLE = "perimetro_bff"
INTEL_ROLE = "perimetro_intel"
_DBNAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def bootstrap(  # noqa: PLR0913, PLR0917
    admin_dsn: str,
    dbname: str,
    owner_password: str,
    app_password: str,
    bff_password: str,
    intel_password: str | None = None,
) -> None:
    if not _DBNAME_RE.fullmatch(dbname):
        raise ValueError("nome de base de dados inválido")
    passwords = [owner_password, app_password, bff_password]
    if intel_password is not None:
        passwords.append(intel_password)
    if min(len(p) for p in passwords) < 24:
        raise ValueError("palavras-passe dos papéis com menos de 24 caracteres")
    roles = (
        (OWNER_ROLE, owner_password),
        (APP_ROLE, app_password),
        (BFF_ROLE, bff_password),
        (INTEL_ROLE, intel_password),
    )
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        for role, password in roles:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            verb = sql.SQL("ALTER") if exists else sql.SQL("CREATE")
            login = (
                sql.SQL("LOGIN PASSWORD {}").format(sql.Literal(password))
                if password is not None
                else sql.SQL("NOLOGIN PASSWORD NULL")
            )
            conn.execute(
                sql.SQL(
                    "{} ROLE {} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE "
                    "NOINHERIT NOREPLICATION {}"
                ).format(verb, sql.Identifier(role), login)
            )
        # Idempotente: o serviço db-init do Compose corre em cada arranque.
        if (
            conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (dbname,)).fetchone()
            is None
        ):
            conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(dbname), sql.Identifier(OWNER_ROLE)
                )
            )
        conn.execute(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(dbname))
        )
        for role in (APP_ROLE, BFF_ROLE, INTEL_ROLE):
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(dbname), sql.Identifier(role)
                )
            )
    # O esquema public não deve permitir criação de objetos por ninguém além do dono.
    admin_db_dsn = psycopg.conninfo.make_conninfo(admin_dsn, dbname=dbname)
    with psycopg.connect(admin_db_dsn, autocommit=True) as conn:
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        conn.execute(sql.SQL("ALTER SCHEMA public OWNER TO {}").format(sql.Identifier(OWNER_ROLE)))
