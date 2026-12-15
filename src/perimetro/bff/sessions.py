"""Sessões do BFF no PostgreSQL (esquema ``perimetro_bff``, papel ``perimetro_bff``).

* O identificador da sessão (256 bits, ``secrets``) só existe no cookie do browser; a
  BD guarda o seu SHA-256. Uma cópia da tabela não permite sequestrar sessões.
* Os tokens do IdP vão cifrados com AES-256-GCM; o AAD liga cada payload ao seu
  ``id_hash``, por isso trocar payloads entre linhas faz a decifra falhar.
* Expiração absoluta de 8 h e por inatividade de 30 min, aplicadas na consulta e
  pela restrição da tabela (8 h).
* Um login cria sempre uma sessão nova e apaga a anterior (fixação de sessão).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import Any

import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

ABSOLUTE_LIFETIME = timedelta(hours=8)
IDLE_TIMEOUT = timedelta(minutes=30)
TOUCH_INTERVAL = timedelta(seconds=60)
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")

Conn = psycopg.Connection[dict[str, Any]]


class UnsafeBffDatabaseError(RuntimeError):
    """O papel do BFF tem privilégios a mais (por exemplo, acesso aos tenants)."""


def derive_keys(master: bytes) -> tuple[bytes, bytes]:
    """Duas chaves independentes (sessões e cookie de login) a partir do segredo."""
    if len(master) != 32:
        raise ValueError("a chave do BFF tem de ter 32 bytes")
    keys = []
    for label in (b"perimetro-bff/sessoes", b"perimetro-bff/login"):
        keys.append(HKDF(hashes.SHA256(), 32, salt=None, info=label).derive(master))
    return keys[0], keys[1]


def seal(key: bytes, aad: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unseal(key: bytes, aad: bytes, blob: bytes) -> bytes | None:
    if len(blob) < 28:
        return None
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except InvalidTag:
        return None


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass(frozen=True, slots=True)
class SessionData:
    issuer: str
    subject: str
    access_token: str
    access_expires_at: float  # epoch (s)
    refresh_token: str | None
    id_token: str | None


def _hash(session_id: str) -> bytes | None:
    if not _SESSION_ID_RE.fullmatch(session_id):
        return None
    return hashlib.sha256(session_id.encode("ascii")).digest()


def _aad(id_hash: bytes) -> bytes:
    return b"perimetro-bff-sessao:" + id_hash


def check_role(conn: psycopg.Connection[Any]) -> None:
    row = conn.execute(
        "SELECT r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb AS elevated, "
        "has_schema_privilege('perimetro', 'USAGE') AS tenants, "
        "has_schema_privilege('perimetro_bff', 'CREATE') AS creates "
        "FROM pg_roles r WHERE r.rolname = current_user"
    ).fetchone()
    if row is None:
        raise UnsafeBffDatabaseError("papel do BFF desconhecido")
    values = row.values() if isinstance(row, dict) else row
    if any(values):
        raise UnsafeBffDatabaseError(
            "o papel do BFF tem privilégios a mais (elevados, tenants ou CREATE)"
        )


class SessionStore:
    def __init__(self, dsn: str, key: bytes, *, max_size: int = 4) -> None:
        if len(key) != 32:
            raise ValueError("chave de sessão com tamanho inválido")
        self._key = key
        self._pool: ConnectionPool[Conn] = ConnectionPool(
            dsn,
            min_size=1,
            max_size=max_size,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=False,
        )

    def open(self) -> None:
        self._pool.open(wait=True)
        with self._pool.connection() as conn, conn.transaction():
            check_role(conn)

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def _tx(self) -> Iterator[Conn]:
        with self._pool.connection() as conn, conn.transaction():
            yield conn

    def _encode(self, id_hash: bytes, data: SessionData) -> bytes:
        return seal(self._key, _aad(id_hash), json.dumps(asdict(data)).encode())

    def _decode(self, id_hash: bytes, blob: bytes) -> SessionData | None:
        raw = unseal(self._key, _aad(id_hash), blob)
        if raw is None:
            return None
        try:
            return SessionData(**json.loads(raw))
        except (TypeError, ValueError):
            return None

    def create(self, data: SessionData, replaces: str | None = None) -> str:
        session_id = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
        id_hash = _hash(session_id)
        if id_hash is None:  # pragma: no cover - formato fixo
            raise RuntimeError("identificador de sessão inválido")
        with self._tx() as conn:
            old = _hash(replaces) if replaces else None
            if old is not None:
                conn.execute("DELETE FROM perimetro_bff.sessions WHERE id_hash = %s", (old,))
            conn.execute(
                "INSERT INTO perimetro_bff.sessions (id_hash, payload, expires_at) "
                "VALUES (%s, %s, now() + %s)",
                (id_hash, self._encode(id_hash, data), ABSOLUTE_LIFETIME),
            )
        return session_id

    def _select(self, conn: Conn, id_hash: bytes, *, lock: bool) -> dict[str, Any] | None:
        query = (
            "SELECT payload, (now() - last_seen) > %s AS stale FROM perimetro_bff.sessions "
            "WHERE id_hash = %s AND expires_at > now() AND last_seen > now() - %s"
        )
        if lock:
            query += " FOR UPDATE"
        return conn.execute(query, (TOUCH_INTERVAL, id_hash, IDLE_TIMEOUT)).fetchone()

    def load(self, session_id: str | None) -> SessionData | None:
        id_hash = _hash(session_id or "")
        if id_hash is None:
            return None
        with self._tx() as conn:
            row = self._select(conn, id_hash, lock=False)
            if row is None:
                return None
            data = self._decode(id_hash, bytes(row["payload"]))
            if data is None:
                conn.execute("DELETE FROM perimetro_bff.sessions WHERE id_hash = %s", (id_hash,))
                return None
            if row["stale"]:
                conn.execute(
                    "UPDATE perimetro_bff.sessions SET last_seen = now() WHERE id_hash = %s",
                    (id_hash,),
                )
        return data

    def update(
        self, session_id: str, change: Callable[[SessionData], SessionData | None]
    ) -> SessionData | None:
        """Lê a sessão com ``FOR UPDATE`` e grava o resultado de ``change`` (por exemplo,
        uma renovação de tokens). Pedidos paralelos esperam pelo primeiro, que é o único
        a usar o refresh token; ``None`` termina a sessão."""
        id_hash = _hash(session_id)
        if id_hash is None:
            return None
        with self._tx() as conn:
            row = self._select(conn, id_hash, lock=True)
            if row is None:
                return None
            current = self._decode(id_hash, bytes(row["payload"]))
            new = change(current) if current is not None else None
            if new is None:
                conn.execute("DELETE FROM perimetro_bff.sessions WHERE id_hash = %s", (id_hash,))
                return None
            conn.execute(
                "UPDATE perimetro_bff.sessions SET payload = %s, last_seen = now() "
                "WHERE id_hash = %s",
                (self._encode(id_hash, new), id_hash),
            )
        return new

    def delete(self, session_id: str | None) -> None:
        id_hash = _hash(session_id or "")
        if id_hash is None:
            return
        with self._tx() as conn:
            conn.execute("DELETE FROM perimetro_bff.sessions WHERE id_hash = %s", (id_hash,))

    def purge_expired(self) -> int:
        with self._tx() as conn:
            cur = conn.execute(
                "DELETE FROM perimetro_bff.sessions "
                "WHERE expires_at <= now() OR last_seen <= now() - %s",
                (IDLE_TIMEOUT,),
            )
            return cur.rowcount
