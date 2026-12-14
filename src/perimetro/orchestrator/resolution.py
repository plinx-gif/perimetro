"""Resolução DNS para o planeamento e para a revalidação no worker.

Tudo o que vem do DNS é controlado por terceiros (o dono do domínio pode ser hostil para
o IP de outra pessoa, e um atacante pode envenenar respostas). Por isso:

* há tetos de nomes, IP por nome e comprimento de cadeia CNAME;
* o PTR só conta se for confirmado nos dois sentidos (FCrDNS);
* a resolução é feita no resolver fixado da zona de scan, nunca no do anfitrião.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

import dns.exception
import dns.name
import dns.resolver
import dns.reversename

from perimetro.core.domain import is_within_scope, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.core.netpolicy import IPAddress

MAX_IPS_PER_NAME = 16
MAX_CNAME_CHAIN = 8
MAX_PTR_NAMES = 8


@dataclass(frozen=True, slots=True)
class Resolution:
    hostname: str
    ips: tuple[IPAddress, ...]
    cname_chain: tuple[str, ...]


class Resolver(Protocol):
    def resolve(self, hostname: str) -> Resolution: ...

    def ptr(self, ip: IPAddress) -> Sequence[str]: ...


class DnsResolver:
    """Resolver real (dnspython) apontado a servidores explícitos."""

    def __init__(self, nameservers: Sequence[str], timeout: float = 3.0) -> None:
        if not nameservers:
            raise ValueError("é obrigatório indicar o resolver fixado")
        self._r = dns.resolver.Resolver(configure=False)
        self._r.nameservers = [str(ipaddress.ip_address(n)) for n in nameservers]
        self._r.lifetime = timeout
        self._r.timeout = timeout

    def resolve(self, hostname: str) -> Resolution:
        ips: list[IPAddress] = []
        chain: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = self._r.resolve(hostname, rdtype, search=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue
            except dns.exception.DNSException:
                continue
            for rrset in answer.response.answer:
                if rrset.rdtype == dns.rdatatype.CNAME:
                    chain.extend(str(r.target).rstrip(".").lower() for r in rrset)
            ips.extend(ipaddress.ip_address(r.address) for r in answer)
        return Resolution(
            hostname=hostname,
            ips=tuple(dict.fromkeys(ips))[:MAX_IPS_PER_NAME],
            cname_chain=tuple(dict.fromkeys(chain))[:MAX_CNAME_CHAIN],
        )

    def ptr(self, ip: IPAddress) -> Sequence[str]:
        try:
            answer = self._r.resolve(dns.reversename.from_address(str(ip)), "PTR", search=False)
        except dns.exception.DNSException:
            return ()
        return [str(r.target).rstrip(".").lower() for r in answer][:MAX_PTR_NAMES]


def confirmed_ptr_names(resolver: Resolver, ip: IPAddress, scope: str) -> tuple[str, ...]:
    """Nomes PTR do IP, dentro do âmbito, que resolvidos voltam a dar o mesmo IP (FCrDNS).

    Nomes PTR fora do âmbito nem são resolvidos: o PTR é escolhido pelo dono do IP, e o
    Orquestrador não faz consultas DNS a nomes arbitrários.
    """
    confirmed: list[str] = []
    for name in list(resolver.ptr(ip))[:MAX_PTR_NAMES]:
        try:
            host = normalize_hostname(name)
        except InvalidDomainError:
            continue
        if not is_within_scope(host, scope):
            continue
        if ip in resolver.resolve(host).ips:
            confirmed.append(host)
    return tuple(confirmed)
