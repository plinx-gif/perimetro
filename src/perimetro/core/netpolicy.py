"""Política de autorização por ativo: decide o que se pode fazer a cada par (hostname, IP).

Três estados (ver especificação, "Revisão de arquitetura externa"):

* ``NONE``: nada de tráfego ativo. Fora do âmbito, excluído ou IP proibido.
* ``PASSIVE``: domínio verificado, mas o IP não está provado como do cliente
  (infraestrutura partilhada, CDN, SaaS, ou sem PTR/bloco declarado). Só se faz
  recolha passiva e um pedido HTTP/TLS ao hostname verificado.
* ``ACTIVE``: IP validado (bloco declarado e validado, ou PTR confirmado no âmbito).
  Permite port scan e templates nuclei do perfil seguro.

O TXT prova o controlo do DNS, não do IP: apontar ``atacante.pt`` para o IP de uma
vítima nunca dá ``ACTIVE``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import IntEnum

from perimetro.core.domain import (
    is_within_scope,
    normalize_hostname,
    normalize_registrable_scope,
)
from perimetro.core.errors import InvalidDomainError, InvalidTargetError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")

# Blocos de uso especial (IANA IPv4/IPv6 Special-Purpose Address Registries) usados para
# recusar redes declaradas que os sobreponham, mesmo que as extremidades sejam públicas.
_SPECIAL_PURPOSE: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/8",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)
# Tamanho máximo de um bloco declarado: evita que um cliente "declare" meia Internet.
MIN_DECLARED_PREFIX = {4: 16, 6: 32}

# Sufixos de CNAME de fornecedores com infraestrutura partilhada entre muitos clientes.
# Lista curada e extensível; um CNAME para estes destinos nunca dá ACTIVE.
DEFAULT_SHARED_CNAME_SUFFIXES: frozenset[str] = frozenset(
    {
        "akamaiedge.net",
        "azureedge.net",
        "azurefd.net",
        "azurewebsites.net",
        "cdn.cloudflare.net",
        "cloudfront.net",
        "edgekey.net",
        "edgesuite.net",
        "fastly.net",
        "ghs.googlehosted.com",
        "github.io",
        "herokudns.com",
        "myshopify.com",
        "netlify.app",
        "outlook.com",
        "s3.amazonaws.com",
        "sharepoint.com",
        "shops.myshopify.com",
        "squarespace.com",
        "trafficmanager.net",
        "vercel-dns.com",
        "wixdns.net",
        "wpengine.com",
    }
)


class AuthorizationState(IntEnum):
    NONE = 0
    PASSIVE = 1
    ACTIVE = 2


@dataclass(frozen=True, slots=True)
class Decision:
    state: AuthorizationState
    reason: str


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    """Âmbito de uma organização para um domínio verificado."""

    verified_scope: str
    declared_networks: tuple[IPNetwork, ...] = ()
    excluded_hostnames: frozenset[str] = frozenset()
    excluded_networks: tuple[IPNetwork, ...] = ()
    shared_cname_suffixes: frozenset[str] = DEFAULT_SHARED_CNAME_SUFFIXES
    shared_networks: tuple[IPNetwork, ...] = ()
    lab_mode: bool = False
    lab_networks: tuple[IPNetwork, ...] = field(default=())

    def __post_init__(self) -> None:
        if normalize_registrable_scope(self.verified_scope) != self.verified_scope:
            raise ValueError("o âmbito tem de vir normalizado")
        for name in self.excluded_hostnames:
            if normalize_hostname(name) != name:
                raise ValueError(f"exclusão tem de vir normalizada: {name!r}")
        if self.lab_mode and not self.lab_networks:
            raise ValueError("o modo lab exige redes de laboratório explícitas")
        for net in self.declared_networks:
            if _network_is_forbidden(net):
                raise ValueError(f"rede declarada não é pública ou é demasiado grande: {net}")


def parse_ip(value: object) -> IPAddress:
    if not isinstance(value, str):
        raise InvalidTargetError("o IP tem de ser texto")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise InvalidTargetError(f"IP inválido: {value!r}") from exc


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    if ip in _NAT64_PREFIX:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def is_forbidden_ip(ip: IPAddress) -> bool:
    """True para tudo o que não é unicast global: privados, CGNAT, loopback, link-local
    (inclui 169.254.169.254, metadados cloud), ULA, multicast, reservados, documentação,
    e IPv6 que embutem um IPv4 proibido (mapeado, 6to4, Teredo, NAT64)."""
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            # Um IPv4 embutido nunca é aceite: ou é proibido, ou é um caminho de
            # tradução que contorna as regras nftables escritas para IPv4.
            return True
    return (
        not ip.is_global
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_private
    )


def _network_is_forbidden(net: IPNetwork) -> bool:
    if net.prefixlen < MIN_DECLARED_PREFIX[net.version]:
        return True
    if any(net.version == sp.version and net.overlaps(sp) for sp in _SPECIAL_PURPOSE):
        return True
    return is_forbidden_ip(net.network_address) or is_forbidden_ip(net.broadcast_address)


def _in_any(ip: IPAddress, networks: Iterable[IPNetwork]) -> bool:
    return any(ip.version == net.version and ip in net for net in networks)


def _matches_suffix(name: str, suffixes: Iterable[str]) -> bool:
    return any(name == s or name.endswith("." + s) for s in suffixes)


def _denial(policy: ScopePolicy, host: str, ip: IPAddress) -> Decision | None:
    """Regras que impedem qualquer tráfego ativo. None se nenhuma se aplica."""
    if not is_within_scope(host, policy.verified_scope):
        return Decision(AuthorizationState.NONE, "hostname fora do âmbito verificado")
    if any(is_within_scope(host, ex) for ex in policy.excluded_hostnames):
        return Decision(AuthorizationState.NONE, "hostname excluído pelo cliente")
    if _in_any(ip, policy.excluded_networks):
        return Decision(AuthorizationState.NONE, "IP excluído pelo cliente")
    if is_forbidden_ip(ip):
        if policy.lab_mode and _in_any(ip, policy.lab_networks):
            return Decision(AuthorizationState.ACTIVE, "rede de laboratório (modo lab)")
        return Decision(AuthorizationState.NONE, "IP não público ou reservado")
    return None


def _shared_reason(policy: ScopePolicy, ip: IPAddress, chain: Sequence[str]) -> str | None:
    """Motivo para limitar a PASSIVE por infraestrutura que o cliente não controla."""
    if any(_matches_suffix(c, policy.shared_cname_suffixes) for c in chain):
        return "CNAME para infraestrutura partilhada"
    if _in_any(ip, policy.shared_networks):
        return "IP em infraestrutura partilhada"
    if any(not is_within_scope(c, policy.verified_scope) for c in chain):
        # CNAME para fora do âmbito: o cliente controla o nome, não o destino.
        return "CNAME aponta para fora do âmbito"
    return None


def _ptr_in_scope(policy: ScopePolicy, names: Sequence[str]) -> bool:
    for ptr in names:
        try:
            if is_within_scope(normalize_hostname(ptr), policy.verified_scope):
                return True
        except InvalidDomainError:
            continue
    return False


def decide(
    policy: ScopePolicy,
    hostname: str,
    ip: IPAddress,
    cname_chain: Sequence[str] = (),
    confirmed_ptr_names: Sequence[str] = (),
) -> Decision:
    """Decide o estado de autorização de um par (hostname, IP).

    ``confirmed_ptr_names`` só pode conter nomes com DNS reverso confirmado nos dois
    sentidos (FCrDNS): PTR do IP aponta para o nome e o nome resolve para o mesmo IP.
    A ordem importa: recusas primeiro, depois infraestrutura partilhada (que prevalece
    sobre declarações do cliente), e só no fim a prova de propriedade do IP.
    """
    try:
        host = normalize_hostname(hostname)
    except InvalidDomainError:
        return Decision(AuthorizationState.NONE, "hostname inválido")
    denial = _denial(policy, host, ip)
    if denial is not None:
        return denial
    shared = _shared_reason(policy, ip, [c.lower().rstrip(".") for c in cname_chain])
    if shared is not None:
        return Decision(AuthorizationState.PASSIVE, shared)
    if _in_any(ip, policy.declared_networks):
        return Decision(AuthorizationState.ACTIVE, "IP em bloco declarado e validado")
    if _ptr_in_scope(policy, confirmed_ptr_names):
        return Decision(AuthorizationState.ACTIVE, "PTR confirmado dentro do âmbito")
    return Decision(AuthorizationState.PASSIVE, "IP sem prova de propriedade")
