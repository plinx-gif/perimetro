"""Limite de pedidos no BFF, por IP e por sessão (token bucket em memória).

Três âmbitos, cada um com ritmo (pedidos por segundo) e rajada:

- ``ip``: todos os pedidos de um IP (o IP real, dado pelo Caddy como proxy de confiança);
- ``auth``: ``/auth/login`` e ``/auth/callback`` por IP, muito mais apertado (força bruta
  e abuso do IdP);
- ``session``: pedidos à API por sessão, para uma sessão roubada ou um script não
  esgotarem a API em nome de um utilizador.

Memória limitada: cada âmbito guarda no máximo ``max_keys`` chaves e descarta a menos
recente. Um atacante que rode IPs só consegue que chaves antigas recomecem com o balde
cheio; não consegue fazer crescer a memória. As sessões são guardadas pelo hash do
cookie, nunca pelo valor.

O estado é de um processo: com várias réplicas do BFF, o limite efetivo multiplica-se
pelo número de réplicas (documentado em docs/operacao.md).
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

DEFAULT_LIMITS = "ip=20:200,auth=1:30,session=10:100"
_SPEC_RE = re.compile(r"^(ip|auth|session)=(\d+(?:\.\d+)?):(\d+)$")
LOG_INTERVAL = 60.0


@dataclass(frozen=True, slots=True)
class Limit:
    rate: float  # pedidos por segundo
    burst: int  # tamanho do balde

    def __post_init__(self) -> None:
        if not 0 < self.rate <= 10_000 or not 1 <= self.burst <= 100_000:
            raise ValueError("limite fora do intervalo")


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float
    logged: float = -math.inf


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    retry_after: int = 0  # segundos, arredondado para cima
    log: bool = False  # primeira recusa da chave neste intervalo: registar


class TokenBuckets:
    def __init__(
        self,
        limit: Limit,
        *,
        max_keys: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = limit
        self._max_keys = max_keys
        self._clock = clock
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def hit(self, key: str) -> Decision:
        now = self._clock()
        limit = self._limit
        with self._lock:
            bucket = self._buckets.pop(key, None)
            if bucket is None:
                bucket = _Bucket(tokens=float(limit.burst), updated=now)
            else:
                elapsed = max(0.0, now - bucket.updated)
                bucket.tokens = min(float(limit.burst), bucket.tokens + elapsed * limit.rate)
                bucket.updated = now
            self._buckets[key] = bucket  # fica como a mais recente
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return Decision(allowed=True)
            retry = max(1, math.ceil((1.0 - bucket.tokens) / limit.rate))
            log = now - bucket.logged >= LOG_INTERVAL
            if log:
                bucket.logged = now
            return Decision(allowed=False, retry_after=retry, log=log)


@dataclass(frozen=True, slots=True)
class RateLimits:
    ip: TokenBuckets
    auth: TokenBuckets
    session: TokenBuckets

    @classmethod
    def from_spec(
        cls, spec: str = DEFAULT_LIMITS, *, clock: Callable[[], float] = time.monotonic
    ) -> RateLimits:
        """``ip=20:200,auth=1:30,session=10:100`` (ritmo por segundo : rajada)."""
        limits: dict[str, Limit] = {}
        for part in spec.split(","):
            match = _SPEC_RE.fullmatch(part.strip())
            if match is None:
                raise ValueError(f"limite inválido: {part!r}")
            limits[match.group(1)] = Limit(float(match.group(2)), int(match.group(3)))
        if set(limits) != {"ip", "auth", "session"}:
            raise ValueError("faltam âmbitos (ip, auth, session)")
        return cls(
            ip=TokenBuckets(limits["ip"], clock=clock),
            auth=TokenBuckets(limits["auth"], clock=clock),
            session=TokenBuckets(limits["session"], clock=clock),
        )


def session_key(cookie: str) -> str:
    """Chave da sessão no limitador: hash do cookie, nunca o valor."""
    return hashlib.sha256(cookie.encode("utf-8", "surrogatepass")).hexdigest()[:32]
