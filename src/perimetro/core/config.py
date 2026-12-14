"""Configuração comum a partir do ambiente. Segredos vêm sempre de ficheiros
(Docker secrets), nunca de variáveis de ambiente, para não aparecerem em
``docker inspect`` nem em /proc/<pid>/environ."""

from __future__ import annotations

import os
from pathlib import Path

import psycopg


def secret_file(variable: str) -> str:
    value = Path(os.environ[variable]).read_text("utf-8").strip()
    if not value:
        raise ValueError(f"segredo vazio: {variable}")
    return value


# Os valores por omissão são nomes de variáveis de ambiente, não palavras-passe.
def db_dsn(  # nosec B107
    user_variable: str = "PERIMETRO_DB_USER",
    password_variable: str = "PERIMETRO_DB_PASSWORD_FILE",  # noqa: S107 - nome da variável
) -> str:
    """DSN montado com ``make_conninfo`` (escapa a palavra-passe corretamente)."""
    return psycopg.conninfo.make_conninfo(
        host=os.environ.get("PERIMETRO_DB_HOST", "postgres"),
        port=os.environ.get("PERIMETRO_DB_PORT", "5432"),
        dbname=os.environ.get("PERIMETRO_DB_NAME", "perimetro"),
        user=os.environ.get(user_variable, "perimetro_app"),
        password=secret_file(password_variable),
        connect_timeout="10",
        application_name=os.environ.get("PERIMETRO_SERVICE", "perimetro"),
    )
