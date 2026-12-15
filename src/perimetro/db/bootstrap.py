"""Criação dos papéis e da base de dados (executado uma vez, por um superutilizador).

* ``perimetro_owner``: dono da base de dados e do esquema; só usado para migrações.
* ``perimetro_app``: papel da aplicação, sem SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE
  e sem posse de objetos (ADR 0005).
* ``perimetro_bff``: papel do BFF (ADR 0013). Só acede ao esquema ``perimetro_bff``
  (sessões); não tem qualquer privilégio sobre os dados dos tenants.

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
_DBNAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def bootstrap(
    admin_dsn: str, dbname: str, owner_password: str, app_password: str, bff_password: str
) -> None:
    if not _DBNAME_RE.fullmatch(dbname):
        raise ValueError("nome de base de dados inválido")
    if min(len(owner_password), len(app_password), len(bff_password)) < 24:
        raise ValueError("palavras-passe dos papéis com menos de 24 caracteres")
    roles = ((OWNER_ROLE, owner_password), (APP_ROLE, app_password), (BFF_ROLE, bff_password))
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        for role, password in roles:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            verb = sql.SQL("ALTER") if exists else sql.SQL("CREATE")
            conn.execute(
                sql.SQL(
                    "{} ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE "
                    "NOINHERIT NOREPLICATION PASSWORD {}"
                ).format(verb, sql.Identifier(role), sql.Literal(password))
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
        for role in (APP_ROLE, BFF_ROLE):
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
