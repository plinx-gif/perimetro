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


class RedisNonceStore:
    def __init__(self, client: _SetNx, prefix: str = "perimetro:nonce:") -> None:
        self._client = client
        self._prefix = prefix

    def claim(self, nonce: str, ttl_seconds: int) -> bool:
        if not _NONCE_RE.fullmatch(nonce):
            return False
        ttl = max(1, min(int(ttl_seconds), MAX_TTL_SECONDS))
        return bool(self._client.set(self._prefix + nonce, "1", nx=True, ex=ttl))
