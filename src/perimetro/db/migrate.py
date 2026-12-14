"""Executor de migrações SQL: ficheiros ``NNNN_nome.sql`` aplicados por ordem, cada um
numa transação, com registo em ``perimetro_schema.migrations``. Corre como dono."""

from __future__ import annotations

import hashlib
import re
from importlib import resources

import psycopg

_NAME_RE = re.compile(r"^\d{4}_[a-z0-9_]+\.sql$")


def _migrations() -> list[tuple[str, str]]:
    files = resources.files("perimetro.db").joinpath("migrations")
    items = [(f.name, f.read_text("utf-8")) for f in files.iterdir() if _NAME_RE.match(f.name)]
    return sorted(items)


def migrate(owner_dsn: str) -> list[str]:
    """Aplica as migrações em falta. Recusa se uma migração já aplicada mudou."""
    applied_now: list[str] = []
    with psycopg.connect(owner_dsn) as conn:
        with conn.transaction():
            conn.execute("CREATE SCHEMA IF NOT EXISTS perimetro_schema")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS perimetro_schema.migrations ("
                " name text PRIMARY KEY, sha256 text NOT NULL,"
                " applied_at timestamptz NOT NULL DEFAULT now())"
            )
        rows = conn.execute("SELECT name, sha256 FROM perimetro_schema.migrations").fetchall()
        done: dict[str, str] = {str(n): str(h) for n, h in rows}
        for name, body in _migrations():
            digest = hashlib.sha256(body.encode()).hexdigest()
            if name in done:
                if done[name] != digest:
                    raise RuntimeError(f"migração {name} foi alterada depois de aplicada")
                continue
            with conn.transaction():
                conn.execute(body.encode())
                conn.execute(
                    "INSERT INTO perimetro_schema.migrations (name, sha256) VALUES (%s, %s)",
                    (name, digest),
                )
            applied_now.append(name)
    return applied_now
