"""Proteção contra SSRF nos webhooks.

Um administrador de uma organização escolhe o URL do webhook. Sem proteção, podia
apontá-lo para a base de dados, o broker, o IdP, o próprio anfitrião ou os metadados da
cloud, e usar o Perímetro para lá chegar. Regras:

1. Na gravação (``validate_webhook_url``): só ``https``, porta 443, nome DNS (nunca um IP
   literal), sem credenciais, sem fragmento, comprimento limitado, e o nome não pode ser
   ``localhost`` nem terminar em sufixos internos.
2. No envio (``resolve_pinned``): o nome é resolvido uma vez; TODOS os endereços têm de
   ser públicos (``is_global`` e fora de intervalos especiais). O pedido vai para esse IP
   fixo, com o nome só no SNI e no Host: um DNS que muda a meio (rebinding) não muda o
   destino.
3. O cliente HTTP não segue redirecionamentos e lê no máximo poucos KB da resposta.

No laboratório, ``allowed_networks`` aceita explicitamente a rede do recetor de teste;
em produção é vazio (o Compose de produção não tem modo lab).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from perimetro.core.domain import normalize_hostname
from perimetro.core.errors import InvalidDomainError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolve = Callable[[str], Sequence[str]]

MAX_URL = 512
_INTERNAL_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".intranet",
    ".lan",
    ".home.arpa",
    ".invalid",
    ".test",
    ".example",
    ".onion",
)
_PATH_RE = re.compile(r"^[A-Za-z0-9/._~!$&'()*+,;=:@%-]*$")


class UnsafeDestinationError(Exception):
    """Destino de alerta recusado (o texto é seguro para mostrar e registar)."""


@dataclass(frozen=True, slots=True)
class Destination:
    hostname: str
    path_and_query: str


def _check_host(host: str, *, lab: bool) -> str:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise UnsafeDestinationError("use um nome DNS, não um endereço IP")
    try:
        name = normalize_hostname(host)
    except InvalidDomainError:
        raise UnsafeDestinationError("nome inválido no URL") from None
    if name == "localhost" or (
        not lab and any(name.endswith(s) or name == s[1:] for s in _INTERNAL_SUFFIXES)
    ):
        raise UnsafeDestinationError("nome interno não permitido")
    if "." not in name:
        raise UnsafeDestinationError("nome sem domínio")
    return name


def validate_webhook_url(url: str, *, lab: bool = False) -> Destination:
    if not isinstance(url, str) or len(url) > MAX_URL:
        raise UnsafeDestinationError("URL inválido ou demasiado longo")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise UnsafeDestinationError("URL com espaços ou caracteres de controlo")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise UnsafeDestinationError("o webhook tem de usar https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeDestinationError("URL com credenciais")
    if parts.fragment:
        raise UnsafeDestinationError("URL com fragmento")
    try:
        port = parts.port
    except ValueError:
        raise UnsafeDestinationError("porta inválida") from None
    if port not in (None, 443):
        raise UnsafeDestinationError("só a porta 443 é permitida")
    name = _check_host(parts.hostname or "", lab=lab)
    path = parts.path or "/"
    if not _PATH_RE.fullmatch(path) or (parts.query and not _PATH_RE.fullmatch(parts.query)):
        raise UnsafeDestinationError("caminho com caracteres não permitidos")
    return Destination(name, path + (f"?{parts.query}" if parts.query else ""))


_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def is_public(ip: IPAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            return is_public(mapped)
        if ip.teredo is not None or any(ip in net for net in _NAT64):
            # Endereços que embrulham um IPv4: o destino real pode ser interno.
            return False
    return bool(
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_private
        and not ip.is_unspecified
    )


def system_resolve(name: str) -> Sequence[str]:
    infos = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def resolve_pinned(
    hostname: str,
    *,
    resolve: Resolve = system_resolve,
    allowed_networks: tuple[IPNetwork, ...] = (),
) -> str:
    """Resolve uma vez e devolve o IP a usar. Recusa se QUALQUER endereço não for
    público: um nome com um IP público e outro privado é tratado como ataque."""
    try:
        raw = list(resolve(hostname))
    except OSError:
        raise UnsafeDestinationError("o nome do webhook não resolve") from None
    if not raw:
        raise UnsafeDestinationError("o nome do webhook não resolve")
    ips: list[IPAddress] = []
    for value in raw[:16]:
        try:
            ips.append(ipaddress.ip_address(value.split("%", 1)[0]))
        except ValueError:
            raise UnsafeDestinationError("resposta DNS inválida") from None
    for ip in ips:
        lab_ok = any(ip in net for net in allowed_networks)
        if not lab_ok and not is_public(ip):
            raise UnsafeDestinationError("o webhook resolve para um endereço não público")
    return str(ips[0])
