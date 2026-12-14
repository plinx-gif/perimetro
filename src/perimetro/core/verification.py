"""Prova de controlo de um domínio por registo DNS TXT.

O token é aleatório, por par (organização, domínio), e guardado no servidor. O registo
publicado é ``_perimetro-verify.<domínio>`` com o valor ``perimetro-verify=<token>``.
Um TXT copiado de outra organização não serve, porque o token esperado é outro.

A verificação é repetida ao criar cada plano de execução (ver orquestrador): provar o
controlo no passado não autoriza scans depois de o registo ser removido.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum

import dns.exception
import dns.resolver

from perimetro.core.domain import normalize_registrable_scope

RECORD_PREFIX = "_perimetro-verify"
VALUE_PREFIX = "perimetro-verify="
TOKEN_BYTES = 32
MAX_TXT_RECORDS = 50

TxtLookup = Callable[[str], Iterable[bytes]]


class VerificationStatus(StrEnum):
    VERIFIED = "verified"
    MISSING = "missing"  # nome sem TXT ou NXDOMAIN
    MISMATCH = "mismatch"  # existem TXT, mas nenhum com o token esperado
    ERROR = "error"  # timeout ou falha do resolver: nunca conta como verificado


@dataclass(frozen=True, slots=True)
class VerificationChallenge:
    domain: str
    token: str

    @property
    def record_name(self) -> str:
        return f"{RECORD_PREFIX}.{self.domain}"

    @property
    def record_value(self) -> str:
        return f"{VALUE_PREFIX}{self.token}"


def new_challenge(domain: object) -> VerificationChallenge:
    """Cria um desafio para um domínio, depois de o validar como âmbito."""
    scope = normalize_registrable_scope(domain)
    return VerificationChallenge(domain=scope, token=secrets.token_urlsafe(TOKEN_BYTES))


class DnsTxtLookup:
    """Consulta TXT via dnspython com timeouts curtos e sem pesquisa por sufixos locais."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 3.0) -> None:
        self._resolver = dns.resolver.Resolver(configure=nameservers is None)
        if nameservers is not None:
            self._resolver.nameservers = nameservers
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        self._resolver.use_search_by_default = False

    def __call__(self, name: str) -> list[bytes]:
        try:
            answer = self._resolver.resolve(name, "TXT", search=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        return [b"".join(rdata.strings) for rdata in answer]


def check_challenge(challenge: VerificationChallenge, lookup: TxtLookup) -> VerificationStatus:
    """Verifica se o TXT esperado está publicado. Falhas do resolver dão ERROR."""
    expected = challenge.record_value.encode("ascii")
    try:
        records = list(lookup(challenge.record_name))
    except (dns.exception.DNSException, OSError):
        return VerificationStatus.ERROR
    if not records:
        return VerificationStatus.MISSING
    for record in records[:MAX_TXT_RECORDS]:
        # Comparação em tempo constante; o valor tem de coincidir por inteiro.
        if hmac.compare_digest(record.strip(), expected):
            return VerificationStatus.VERIFIED
    return VerificationStatus.MISMATCH
