"""WAF e CDN à frente do site, e origem acessível sem eles (ADR 0036).

Funções puras sobre o que o httpx viu. O Perímetro não protege tráfego (não é um CDN
nem um WAF): diz ao cliente se a proteção que pagou pode ser contornada.

A origem exposta é inferida dentro do mesmo scan: um nome do domínio está atrás de um
CDN/WAF e outro nome do mesmo domínio, num IP que não é do CDN, serve o mesmo site
(mesma impressão do corpo, ou o mesmo título não genérico). Não se pede nada a mais: só
se comparam respostas que o httpx já obteve para alvos autorizados do plano.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from perimetro.scanners.jsonl_parsers import HttpObservation

RULE = "origem-exposta"
TIER = "P2"
SCORE = 70.0
DEADLINE_DAYS = 7

# Cabeçalhos que só um fornecedor envia (nomes como o httpx os normaliza).
_HEADER_SIGNS: tuple[tuple[str, str | None, str], ...] = (
    ("cf_ray", None, "cloudflare"),
    ("server", "cloudflare", "cloudflare"),
    ("x_sucuri_id", None, "sucuri"),
    ("server", "sucuri", "sucuri"),
    ("x_iinfo", None, "imperva"),
    ("x_amz_cf_id", None, "cloudfront"),
    ("via", "cloudfront", "cloudfront"),
    ("x_azure_ref", None, "azure front door"),
    ("x_akamai_transformed", None, "akamai"),
    ("akamai_grn", None, "akamai"),
    ("server", "akamaighost", "akamai"),
    ("x_served_by", "cache-", "fastly"),
    ("via", "varnish", "fastly"),
)

# Títulos que muitos servidores diferentes mostram: não provam que é o mesmo site.
GENERIC_TITLES = frozenset(
    {
        "",
        "home",
        "index",
        "index of /",
        "welcome to nginx!",
        "apache2 ubuntu default page: it works",
        "iis windows server",
        "403 forbidden",
        "404 not found",
        "it works!",
        "login",
        "test page for the nginx http server on fedora",
        "default web site page",
        "untitled",
        "document",
    }
)


def protection(obs: HttpObservation) -> str | None:
    """Fornecedor de CDN/WAF à frente deste serviço, ou None."""
    if obs.cdn_type in {"cdn", "waf"} and obs.cdn_name:
        return obs.cdn_name
    for header, needle, vendor in _HEADER_SIGNS:
        value = obs.headers.get(header)
        if value is None:
            continue
        if needle is None or needle in value.lower():
            return vendor
    return None


@dataclass(frozen=True, slots=True)
class Seen:
    hostname: str
    obs: HttpObservation


@dataclass(frozen=True, slots=True)
class ExposedOrigin:
    origin: Seen  # o nome e o serviço sem proteção
    front: Seen  # o nome atrás do CDN/WAF
    vendor: str
    by_hash: bool


def _same_site(a: HttpObservation, b: HttpObservation) -> bool | None:
    """True se for o mesmo corpo, False se só o título coincidir, None se nada."""
    if a.body_hash and a.body_hash == b.body_hash:
        return True
    title = a.title.strip().lower()
    if title not in GENERIC_TITLES and len(title) >= 4 and title == b.title.strip().lower():
        return False
    return None


def _ok(obs: HttpObservation) -> bool:
    return 200 <= obs.status_code < 400


def exposed_origins(seen: Iterable[Seen]) -> list[ExposedOrigin]:
    items = [s for s in seen if _ok(s.obs)]
    fronts = [(s, v) for s in items if (v := protection(s.obs)) is not None]
    plain: Sequence[Seen] = [s for s in items if protection(s.obs) is None]
    found: dict[tuple[str, str, int], ExposedOrigin] = {}
    for front, vendor in fronts:
        for other in plain:
            if other.obs.ip == front.obs.ip or other.hostname == front.hostname:
                continue
            same = _same_site(front.obs, other.obs)
            if same is None:
                continue
            key = (other.hostname, other.obs.ip, other.obs.port)
            if key not in found or (same and not found[key].by_hash):
                found[key] = ExposedOrigin(other, front, vendor, same)
    return list(found.values())


def rationale(found: ExposedOrigin) -> tuple[str, ...]:
    how = "o mesmo conteúdo" if found.by_hash else "a mesma página (mesmo título)"
    return (
        f"{found.front.hostname} está atrás de {found.vendor} (CDN/WAF), mas "
        f"{found.origin.hostname} ({found.origin.obs.ip}) serve {how} sem essa proteção.",
        "Quem chegar a este IP contorna o WAF, o limite de pedidos e a proteção contra DDoS.",
        "Confirmar se é a origem do site.",
        "Correção: na origem, aceitar HTTP/HTTPS só dos IP do CDN (firewall) ou usar um "
        "túnel do fornecedor; retirar o registo DNS que aponta para a origem e, se o IP "
        "já foi público, mudá-lo.",
    )
