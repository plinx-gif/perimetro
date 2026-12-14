"""Plano de execução assinado (manifesto) entre o Orquestrador e os workers de scan.

* Assinatura Ed25519: só o Orquestrador tem a chave privada; os workers e o Processador
  têm apenas a chave pública, por isso um worker comprometido não consegue forjar planos.
* Validade curta (máximo 2 h) e ``nonce`` de uso único contra replay.
* Os alvos levam o IP já fixado e o estado de autorização; o worker não resolve DNS
  por conta própria e o Processador recusa resultados para alvos fora do plano.
* Serialização canónica (JSON com chaves ordenadas) para que a assinatura seja estável.

Uma assinatura válida prova origem e integridade, não que o conteúdo seja seguro:
o worker volta a validar os alvos com :mod:`perimetro.core.netpolicy` antes de agir.
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from perimetro.core.domain import normalize_hostname, normalize_registrable_scope
from perimetro.core.errors import InvalidDomainError, ManifestError
from perimetro.core.netpolicy import AuthorizationState, is_forbidden_ip, parse_ip

MANIFEST_VERSION = 1
MAX_TTL = timedelta(hours=2)
CLOCK_SKEW = timedelta(seconds=30)
MAX_TARGETS = 2048
MAX_TOKEN_BYTES = 512 * 1024


class Tool(StrEnum):
    SUBFINDER = "subfinder"
    DNSX = "dnsx"
    HTTPX = "httpx"
    NUCLEI = "nuclei"
    NAABU = "naabu"
    NMAP = "nmap"


# Ferramentas que geram tráfego ativo para o IP: exigem estado ACTIVE.
ACTIVE_TOOLS = frozenset({Tool.NUCLEI, Tool.NAABU, Tool.NMAP})
# Ferramentas permitidas com estado PASSIVE (recolha passiva e um pedido HTTP/TLS).
PASSIVE_TOOLS = frozenset({Tool.SUBFINDER, Tool.DNSX, Tool.HTTPX})


class Profile(StrEnum):
    SAFE = "safe"  # único perfil no MVP


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Target(_Strict):
    hostname: str
    ip: str
    state: AuthorizationState
    tools: tuple[Tool, ...]

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str) -> str:
        try:
            normalized = normalize_hostname(value)
        except InvalidDomainError as exc:
            raise ValueError(str(exc)) from exc
        if normalized != value:
            raise ValueError("hostname tem de vir normalizado")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Target:
        ip = parse_ip(self.ip)
        if str(ip) != self.ip:
            raise ValueError("IP tem de vir na forma canónica")
        if self.state is AuthorizationState.NONE:
            raise ValueError("alvos sem autorização não entram no plano")
        if not self.tools or len(set(self.tools)) != len(self.tools):
            raise ValueError("lista de ferramentas vazia ou repetida")
        if self.state is AuthorizationState.PASSIVE and set(self.tools) & ACTIVE_TOOLS:
            raise ValueError("ferramentas ativas exigem estado ACTIVE")
        return self


class Manifest(_Strict):
    version: Annotated[int, Field(ge=MANIFEST_VERSION, le=MANIFEST_VERSION)]
    job_id: str
    org_id: str
    scope: str
    profile: Profile
    lab_mode: bool
    targets: Annotated[tuple[Target, ...], Field(min_length=1, max_length=MAX_TARGETS)]
    issued_at: int
    expires_at: int
    nonce: Annotated[str, Field(min_length=22, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]

    @field_validator("job_id", "org_id")
    @classmethod
    def _uuid(cls, value: str) -> str:
        if str(uuid.UUID(value)) != value:
            raise ValueError("UUID tem de vir na forma canónica")
        return value

    @field_validator("scope")
    @classmethod
    def _scope(cls, value: str) -> str:
        try:
            normalized = normalize_registrable_scope(value)
        except InvalidDomainError as exc:
            raise ValueError(str(exc)) from exc
        if normalized != value:
            raise ValueError("âmbito tem de vir normalizado")
        return value

    @model_validator(mode="after")
    def _checks(self) -> Manifest:
        ttl = self.expires_at - self.issued_at
        if ttl <= 0 or ttl > MAX_TTL.total_seconds():
            raise ValueError("validade do plano fora do intervalo permitido")
        for target in self.targets:
            if not (target.hostname == self.scope or target.hostname.endswith("." + self.scope)):
                raise ValueError(f"alvo fora do âmbito: {target.hostname}")
            if is_forbidden_ip(parse_ip(target.ip)) and not self.lab_mode:
                raise ValueError(f"IP proibido no plano: {target.ip}")
        return self

    def allows(self, hostname: str, ip: str, tool: Tool) -> bool:
        """True se o plano autoriza ``tool`` contra o par exato (hostname, IP)."""
        return any(t.hostname == hostname and t.ip == ip and tool in t.tools for t in self.targets)


class NonceStore(Protocol):
    def claim(self, nonce: str, ttl_seconds: int) -> bool:
        """Regista o nonce de forma atómica. Devolve False se já existia.

        Em produção: ``SET perimetro:nonce:<n> 1 NX EX <ttl>`` no Redis.
        """
        ...


class MemoryNonceStore:
    """Implementação em memória, para testes e para um único processo."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, nonce: str, ttl_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            self._seen = {n: exp for n, exp in self._seen.items() if exp > now}
            if nonce in self._seen:
                return False
            self._seen[nonce] = now + ttl_seconds
            return True


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _canonical(manifest: Manifest) -> bytes:
    return json.dumps(
        manifest.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def build_manifest(  # noqa: PLR0913 - argumentos só por nome
    *,
    job_id: str,
    org_id: str,
    scope: str,
    targets: list[Target],
    ttl: timedelta = timedelta(hours=1),
    lab_mode: bool = False,
    now: datetime | None = None,
) -> Manifest:
    issued = int((now or datetime.now(UTC)).timestamp())
    return Manifest(
        version=MANIFEST_VERSION,
        job_id=job_id,
        org_id=org_id,
        scope=scope,
        profile=Profile.SAFE,
        lab_mode=lab_mode,
        targets=tuple(targets),
        issued_at=issued,
        expires_at=issued + int(ttl.total_seconds()),
        nonce=secrets.token_urlsafe(24),
    )


def sign(manifest: Manifest, key: Ed25519PrivateKey) -> str:
    payload = _canonical(manifest)
    return f"{_b64e(payload)}.{_b64e(key.sign(payload))}"


def verify(
    token: str,
    public_key: Ed25519PublicKey,
    nonces: NonceStore,
    *,
    now: datetime | None = None,
    consume: bool = True,
) -> Manifest:
    """Valida assinatura, esquema, validade e replay. Qualquer falha levanta ManifestError.

    ``consume=False`` permite ao Processador validar resultados de um plano já consumido
    pelo worker sem gastar o nonce outra vez.
    """
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or token.count(".") != 1:
        raise ManifestError("formato do plano inválido")
    payload_b64, sig_b64 = token.split(".")
    try:
        payload = _b64d(payload_b64)
        signature = _b64d(sig_b64)
    except (binascii.Error, ValueError) as exc:
        raise ManifestError("codificação do plano inválida") from exc
    try:
        public_key.verify(signature, payload)
    except InvalidSignature as exc:
        raise ManifestError("assinatura inválida") from exc
    try:
        data = json.loads(payload)
        manifest = Manifest.model_validate(data, strict=False)
    except (ValueError, ValidationError) as exc:
        raise ManifestError(f"plano mal formado: {exc}") from exc
    if _canonical(manifest) != payload:
        raise ManifestError("plano não está na forma canónica")

    current = int((now or datetime.now(UTC)).timestamp())
    if manifest.issued_at > current + CLOCK_SKEW.total_seconds():
        raise ManifestError("plano emitido no futuro")
    if current >= manifest.expires_at:
        raise ManifestError("plano expirado")
    if consume:
        remaining = max(1, manifest.expires_at - current)
        if not nonces.claim(manifest.nonce, remaining + int(CLOCK_SKEW.total_seconds())):
            raise ManifestError("plano repetido (replay)")
    return manifest
