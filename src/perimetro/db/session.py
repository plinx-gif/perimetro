"""Pool de ligações com contexto de tenant por transação.

Cada operação corre dentro de uma transação explícita com ``set_config(..., true)``
(equivalente a SET LOCAL): o contexto expira no COMMIT/ROLLBACK e nunca passa para o
pedido seguinte que reutilize a mesma ligação do pool. Ao devolver a ligação ao pool,
``RESET ALL`` limpa qualquer configuração de sessão.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from perimetro.db.safety import assert_safe

Conn = psycopg.Connection[dict[str, object]]


def _reset(conn: psycopg.Connection[Any]) -> None:
    # Em modo transacional o RESET abre uma transação: tem de ser confirmado, senão o
    # pool descarta a ligação (seguro, mas desperdiça ligações).
    conn.execute("RESET ALL")
    conn.commit()


class Database:
    def __init__(self, app_dsn: str, min_size: int = 1, max_size: int = 10) -> None:
        self._pool: ConnectionPool[Conn] = ConnectionPool(
            app_dsn,
            min_size=min_size,
            max_size=max_size,
            kwargs={"row_factory": dict_row, "autocommit": False},
            reset=_reset,
            open=False,
        )

    def open(self) -> None:
        self._pool.open(wait=True)
        with self._pool.connection() as conn, conn.transaction():
            assert_safe(conn)

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def tenant(self, org_id: uuid.UUID, user_id: uuid.UUID | None = None) -> Iterator[Conn]:
        """Transação com o tenant ``org_id``. Exceções fazem ROLLBACK."""
        if not isinstance(org_id, uuid.UUID):
            raise TypeError("org_id tem de ser UUID")
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SELECT set_config('app.org_id', %s, true)", (str(org_id),))
            if user_id is not None:
                conn.execute("SELECT set_config('app.user_id', %s, true)", (str(user_id),))
            yield conn

    @contextmanager
    def identity(self) -> Iterator[Conn]:
        """Transação sem tenant, só para resolver identidades OIDC."""
        with self._pool.connection() as conn, conn.transaction():
            yield conn

    def resolve_user(self, issuer: str, subject: str, email: str | None) -> uuid.UUID:
        with self.identity() as conn:
            row = conn.execute(
                "SELECT perimetro.resolve_user(%s, %s, %s) AS id", (issuer, subject, email)
            ).fetchone()
        if row is None or not isinstance(row["id"], uuid.UUID):
            raise RuntimeError("falha ao resolver utilizador")
        return row["id"]
