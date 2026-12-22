"""Software em fim de vida, com o catálogo do endoflife.date guardado no código (ADR 0047).

O catálogo (data/eol.json) é gerado por deploy/scripts/eol_catalogo.py a partir de um
commit fixo do endoflife.date e revisto em cada versão: não há consultas em produção,
funciona sem Internet e o resultado de um scan não depende de um serviço externo.

A versão vem do alvo (banner do servidor, cabeçalho X-Powered-By, tecnologias do httpx):
pode estar escondida, ser falsa ou ser de uma distribuição que corrige falhas sem mudar
a versão (Debian, Ubuntu, RHEL fazem backports). Por isso o achado é "potencial" e a
justificação diz que se confirme no servidor.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from functools import cache
from importlib import resources

RULE = "software-fim-de-vida"
SCORE = {"P2": 65.0, "P3": 45.0}
LONG_AGO = timedelta(days=365)
MAX_TEXT = 2048

# Produto do catálogo -> expressão que apanha a versão no texto do serviço. A versão tem de
# vir colada ao nome (separada por espaço, "/" ou ":"), como nos banners e no httpx.
_DETECT: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (key, re.compile(expr, re.IGNORECASE))
    for key, expr in (
        ("nginx", r"\bnginx[/: ]v?(\d+\.\d+(?:\.\d+)?)"),
        ("apache-http-server", r"\bApache(?: httpd| HTTP Server)?[/: ](\d+\.\d+(?:\.\d+)?)"),
        ("tomcat", r"\b(?:Apache[ -])?Tomcat[/: ](\d+(?:\.\d+){0,2})"),
        ("php", r"\bPHP[/: ](\d+\.\d+(?:\.\d+)?)"),
        ("mariadb", r"\bMariaDB[/: ](\d+\.\d+(?:\.\d+)?)"),
        ("mysql", r"\bMySQL[/: ](\d+\.\d+(?:\.\d+)?)"),
        ("postgresql", r"\bPostgreSQL(?: DB)?[/: ](\d+(?:\.\d+){0,2})"),
        ("wordpress", r"\bWordPress[/: ](\d+\.\d+(?:\.\d+)?)"),
        ("drupal", r"\bDrupal[/: ](\d+(?:\.\d+)?)"),
        ("joomla", r"\bJoomla!?[/: ](\d+(?:\.\d+)?)"),
        ("nodejs", r"\bNode\.?js[/: ]v?(\d+(?:\.\d+)?)"),
        ("openssl", r"\bOpenSSL[/: ](\d+\.\d+\.\d+[a-z]?)"),
        ("jquery", r"\bjQuery[/: ](\d+(?:\.\d+)?)"),
    )
)


@dataclass(frozen=True, slots=True)
class Cycle:
    name: str
    eol: date | bool  # data de fim, True (sem data) ou False (com suporte)


@dataclass(frozen=True, slots=True)
class Product:
    key: str
    name: str
    cycles: tuple[Cycle, ...]


@dataclass(frozen=True, slots=True)
class EolMatch:
    product: Product
    version: str
    cycle: Cycle
    since: date | None  # None: fim de vida sem data publicada


@cache
def catalog() -> tuple[str, dict[str, Product]]:
    """Fonte (commit do endoflife.date) e produtos. Lido uma vez por processo."""
    raw = resources.files("perimetro.intel").joinpath("data/eol.json").read_bytes()
    data = json.loads(raw)
    products: dict[str, Product] = {}
    for key, item in data["produtos"].items():
        cycles = []
        for c in item["ciclos"]:
            eol = c["eol"]
            cycles.append(
                Cycle(
                    str(c["ciclo"]), date.fromisoformat(eol) if isinstance(eol, str) else bool(eol)
                )
            )
        products[key] = Product(key, str(item["nome"]), tuple(cycles))
    return str(data["fonte"]), products


def _cycle_for(product: Product, version: str) -> Cycle | None:
    """O ciclo mais específico que contém a versão ("9.6" para 9.6.24, "16" para 16.2)."""
    version = version.rstrip("abcdefghijklmnopqrstuvwxyz")  # 1.0.2k -> 1.0.2 (OpenSSL)
    best: Cycle | None = None
    for c in product.cycles:
        if (version == c.name or version.startswith(c.name + ".")) and (
            best is None or len(c.name) > len(best.name)
        ):
            best = c
    return best


def find(text: str, today: date) -> list[EolMatch]:
    """Produtos em fim de vida no texto do serviço (um por produto)."""
    _, products = catalog()
    text = text[:MAX_TEXT]
    out: list[EolMatch] = []
    for key, pattern in _DETECT:
        m = pattern.search(text)
        product = products.get(key)
        if m is None or product is None:
            continue
        if key == "mysql" and "mariadb" in text.lower():
            continue  # o MariaDB anuncia-se como "MySQL 5.5.5-10.x-MariaDB"
        version = m.group(1)
        cycle = _cycle_for(product, version)
        if cycle is None or cycle.eol is False:
            continue
        if isinstance(cycle.eol, date):
            if cycle.eol > today:
                continue
            out.append(EolMatch(product, version, cycle, cycle.eol))
        else:
            out.append(EolMatch(product, version, cycle, None))
    return out


def tier(found: EolMatch, today: date) -> str:
    """P2 se o fim de vida passou há mais de um ano (ou não tem data); P3 se é recente."""
    if found.since is None or today - found.since > LONG_AGO:
        return "P2"
    return "P3"


def rationale(found: EolMatch) -> list[str]:
    source, _ = catalog()
    when = "sem data publicada" if found.since is None else f"desde {found.since.isoformat()}"
    return [
        f"{found.product.name} {found.version} (ciclo {found.cycle.name}) está em fim de vida "
        f"{when}: já não recebe correções de segurança.",
        "A versão vem do próprio serviço. Confirme no servidor: distribuições como Debian, "
        "Ubuntu e RHEL corrigem falhas sem mudar a versão (backports).",
        f"Fonte: {source}.",
    ]


def dedup_key(org: uuid.UUID, hostname: str, ip: str, port: int, product: str) -> str:
    raw = "|".join(map(str, (org, hostname, ip, port, RULE, product)))
    return hashlib.sha256(raw.encode()).hexdigest()
