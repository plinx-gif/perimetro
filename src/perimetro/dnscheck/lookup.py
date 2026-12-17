"""Consultas DNS para as verificações de domínio (ADR 0034).

A distinção que importa: "não existe" (NXDOMAIN ou sem registos desse tipo) é uma
resposta; um timeout ou SERVFAIL não é. Uma verificação que recebe ``ERROR`` fica
inconclusiva: não cria achados nem dá nada por corrigido. Sem isto, um resolver lento
faria aparecer e desaparecer "DMARC em falta" de scan para scan.

Tudo o que vem do DNS é controlado por terceiros: respostas com tetos de registos e de
comprimento, texto limpo de caracteres de controlo.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import dns.exception
import dns.resolver

MAX_RECORDS = 32
MAX_RECORD_LEN = 1024


class Status(StrEnum):
    OK = "ok"
    NXDOMAIN = "nxdomain"
    NODATA = "nodata"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Answer:
    status: Status
    records: tuple[str, ...] = ()

    @property
    def conclusive(self) -> bool:
        return self.status is not Status.ERROR

    @property
    def empty(self) -> bool:
        return self.status in (Status.NXDOMAIN, Status.NODATA)


class Lookup(Protocol):
    def query(self, name: str, rdtype: str) -> Answer: ...


def _clean(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)[:MAX_RECORD_LEN]


def _text(rdata: object, rdtype: str) -> str:
    if rdtype == "TXT":
        strings = getattr(rdata, "strings", ())
        return _clean(b"".join(strings).decode("utf-8", "replace"))
    if rdtype == "MX":
        return _clean(str(getattr(rdata, "exchange", "")).rstrip(".").lower())
    if rdtype == "CNAME":
        return _clean(str(getattr(rdata, "target", "")).rstrip(".").lower())
    return _clean(str(rdata))


class DnsLookup:
    """Consultas pelo resolver fixado (o mesmo do planeamento), sem pesquisa local."""

    def __init__(self, nameservers: Sequence[str], timeout: float = 3.0) -> None:
        if not nameservers:
            raise ValueError("é obrigatório indicar o resolver fixado")
        self._r = dns.resolver.Resolver(configure=False)
        self._r.nameservers = [str(ipaddress.ip_address(n)) for n in nameservers]
        self._r.lifetime = timeout
        self._r.timeout = timeout

    def query(self, name: str, rdtype: str) -> Answer:
        try:
            answer = self._r.resolve(name, rdtype, search=False, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return Answer(Status.NXDOMAIN)
        except (dns.exception.DNSException, ValueError):
            return Answer(Status.ERROR)
        if answer.rrset is None:
            return Answer(Status.NODATA)
        records = tuple(_text(r, rdtype) for r in list(answer.rrset)[:MAX_RECORDS])
        return Answer(Status.OK, records)
