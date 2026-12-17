"""Plano de execução assinado (manifesto) entre o Orquestrador e os workers de scan.

* Assinatura Ed25519: só o Orquestrador tem a chave privada; os workers e o Processador
  têm apenas as chaves públicas, por isso um worker comprometido não consegue forjar planos.
* ``key_id`` no plano e no token: permite rodar chaves (várias chaves públicas aceites em
  simultâneo durante a transição) e revogar uma chave retirando-a do ``keyring``.
* ``parameters``: ritmo, portas e templates aprovados pelo Orquestrador, com tetos rígidos
  validados aqui. O worker usa estes valores; não tem constantes próprias.
* Validade curta (máximo 2 h) e ``nonce`` de uso único contra replay.
* Os alvos levam o IP já fixado e o estado de autorização; o worker não resolve DNS
  por conta própria e o Processador recusa resultados para alvos fora do plano.
* Serialização canónica (JSON com chaves ordenadas) para que a assinatura seja estável.

Uma assinatura válida prova origem e integridade, não autorização efetiva: não impede
um plano demasiado abrangente emitido por um Orquestrador comprometido. Por isso o worker
volta a validar os alvos (IP proibidos, âmbito, ferramentas por estado) e os tetos dos
parâmetros, e o replay é travado pelo ``nonce``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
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
    JSSCAN = "jsscan"  # segredos e source maps do próprio site (ADR 0035)


# Ferramentas que geram tráfego ativo para o IP: exigem estado ACTIVE.
ACTIVE_TOOLS = frozenset({Tool.NUCLEI, Tool.NAABU, Tool.NMAP, Tool.JSSCAN})
# Ferramentas permitidas com estado PASSIVE (recolha passiva e um pedido HTTP/TLS).
PASSIVE_TOOLS = frozenset({Tool.SUBFINDER, Tool.DNSX, Tool.HTTPX})


class Profile(StrEnum):
    SAFE = "safe"  # único perfil no MVP


# Tetos rígidos: nenhum plano assinado pode pedir mais do que isto.
MAX_RATE_PPS = 300
MAX_TOP_PORTS = 1000
ALLOWED_NUCLEI_TAGS = frozenset({"cve", "exposure", "misconfig", "tech", "panel", "ssl"})
KEY_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{0,31}$"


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


class ScanParameters(_Strict):
    rate_pps: Annotated[int, Field(ge=1, le=MAX_RATE_PPS)] = 150
    top_ports: Annotated[int, Field(ge=1, le=MAX_TOP_PORTS)] = 1000
    nuclei_tags: tuple[str, ...] = ("cve", "exposure", "misconfig", "tech")
    nuclei_templates_version: Annotated[str, Field(pattern=r"^v\d+\.\d+\.\d+$")] = "v10.5.3"

    @field_validator("nuclei_tags")
    @classmethod
    def _tags(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value or not set(value) <= ALLOWED_NUCLEI_TAGS or len(set(value)) != len(value):
            raise ValueError("tags nuclei vazias, repetidas ou fora da lista permitida")
        return value


class Manifest(_Strict):
    version: Annotated[int, Field(ge=MANIFEST_VERSION, le=MANIFEST_VERSION)]
    key_id: Annotated[str, Field(pattern=KEY_ID_PATTERN)]
    job_id: str
    org_id: str
    scope: str
    profile: Profile
    parameters: ScanParameters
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
    key_id: str,
    job_id: str,
    org_id: str,
    scope: str,
    targets: list[Target],
    parameters: ScanParameters | None = None,
    ttl: timedelta = timedelta(hours=1),
    lab_mode: bool = False,
    now: datetime | None = None,
) -> Manifest:
    issued = int((now or datetime.now(UTC)).timestamp())
    return Manifest(
        version=MANIFEST_VERSION,
        key_id=key_id,
        job_id=job_id,
        org_id=org_id,
        scope=scope,
        profile=Profile.SAFE,
        parameters=parameters or ScanParameters(),
        lab_mode=lab_mode,
        targets=tuple(targets),
        issued_at=issued,
        expires_at=issued + int(ttl.total_seconds()),
        nonce=secrets.token_urlsafe(24),
    )


@dataclass(frozen=True, slots=True)
class SigningKey:
    """Chave privada do Orquestrador. Nunca existe nos contentores dos workers."""

    key_id: str
    signer: Ed25519PrivateKey

    def __post_init__(self) -> None:
        if not re.fullmatch(KEY_ID_PATTERN, self.key_id):
            raise ValueError("key_id inválido")


Keyring = Mapping[str, Ed25519PublicKey]


def sign(manifest: Manifest, key: SigningKey) -> str:
    """Token ``<key_id>.<payload>.<assinatura>``; o key_id também vai assinado no payload."""
    if manifest.key_id != key.key_id:
        raise ManifestError("key_id do plano não corresponde à chave de assinatura")
    payload = _canonical(manifest)
    return f"{key.key_id}.{_b64e(payload)}.{_b64e(key.signer.sign(payload))}"


def verify(  # noqa: PLR0913 - opções só por nome
    token: str,
    keyring: Keyring,
    nonces: NonceStore,
    *,
    now: datetime | None = None,
    consume: bool = True,
    allow_expired: bool = False,
) -> Manifest:
    """Valida chave, assinatura, esquema, validade e replay. Falhas levantam ManifestError.

    ``keyring`` contém só as chaves públicas aceites; revogar uma chave é retirá-la daqui.
    ``consume=False`` permite ao Processador validar resultados de um plano já consumido
    pelo worker sem gastar o nonce outra vez.
    """
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or token.count(".") != 2:
        raise ManifestError("formato do plano inválido")
    key_id, payload_b64, sig_b64 = token.split(".")
    public_key = keyring.get(key_id) if re.fullmatch(KEY_ID_PATTERN, key_id) else None
    if public_key is None:
        raise ManifestError("chave de assinatura desconhecida ou revogada")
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
    if manifest.key_id != key_id:
        raise ManifestError("key_id do token não corresponde ao do plano")

    current = int((now or datetime.now(UTC)).timestamp())
    if manifest.issued_at > current + CLOCK_SKEW.total_seconds():
        raise ManifestError("plano emitido no futuro")
    # allow_expired só serve para revogar (kill switch): nunca para executar.
    if current >= manifest.expires_at and not allow_expired:
        raise ManifestError("plano expirado")
    if consume:
        remaining = max(1, manifest.expires_at - current)
        if not nonces.claim(manifest.nonce, remaining + int(CLOCK_SKEW.total_seconds())):
            raise ManifestError("plano repetido (replay)")
    return manifest
