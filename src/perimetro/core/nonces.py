"""Armazenamento de nonces partilhado entre workers (Redis do broker de scan).

``SET key 1 NX EX ttl`` é atómico: dois workers que recebam o mesmo plano ao mesmo
tempo não conseguem ambos reclamar o mesmo passo.
"""

from __future__ import annotations

import re
from typing import Protocol

_NONCE_RE = re.compile(r"^[A-Za-z0-9_:-]{1,128}$")
MAX_TTL_SECONDS = 3 * 3600


class _SetNx(Protocol):
    def set(self, name: str, value: str, *, nx: bool, ex: int) -> object: ...


class _Exists(Protocol):
    def exists(self, *names: str) -> int: ...


class _SetEx(Protocol):
    def set(self, name: str, value: str, *, ex: int) -> object: ...


class RevocationStore(Protocol):
    def is_revoked(self, nonce: str) -> bool: ...


class NoRevocations:
    def is_revoked(self, nonce: str) -> bool:
        return False


REVOKED_PREFIX = "perimetro:revoked:"


class RedisRevocationReader:
    """Leitura das revogações (workers: só EXISTS sobre perimetro:revoked:*)."""

    def __init__(self, client: _Exists) -> None:
        self._client = client

    def is_revoked(self, nonce: str) -> bool:
        if not _NONCE_RE.fullmatch(nonce):
            return True  # nonce estranho: tratar como revogado (fail closed)
        return bool(self._client.exists(REVOKED_PREFIX + nonce))


def revoke(client: _SetEx, nonce: str, ttl_seconds: int) -> None:
    """Marca o plano como revogado (controlador de egress)."""
    if not _NONCE_RE.fullmatch(nonce):
        raise ValueError("nonce inválido")
    client.set(REVOKED_PREFIX + nonce, "1", ex=max(1, min(int(ttl_seconds), MAX_TTL_SECONDS)))


class RedisNonceStore:
    def __init__(self, client: _SetNx, prefix: str = "perimetro:nonce:") -> None:
        self._client = client
        self._prefix = prefix

    def claim(self, nonce: str, ttl_seconds: int) -> bool:
        if not _NONCE_RE.fullmatch(nonce):
            return False
        ttl = max(1, min(int(ttl_seconds), MAX_TTL_SECONDS))
        return bool(self._client.set(self._prefix + nonce, "1", nx=True, ex=ttl))
