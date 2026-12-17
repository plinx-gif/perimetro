"""Contas da empresa em fugas de dados públicas, pelo Have I Been Pwned (ADR 0040).

Usa a pesquisa por domínio da API v3 do HIBP. Exige uma chave paga e que o domínio esteja
verificado na conta HIBP do operador: o HIBP só responde por domínios que quem pergunta
controla, a mesma regra do Perímetro.

O que se guarda é o mínimo para agir: quantas contas, em que fugas, quando e se houve
palavras-passe. Os endereços de email não ficam na BD (RGPD: minimização). A lista de
contas vê-se no painel do HIBP, onde o domínio está verificado.

Tudo o que vem do HIBP é tratado como dados de terceiros: esquema estrito, tetos de
tamanho e de número de entradas, texto limpo antes de entrar num relatório.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from perimetro.core.errors import FeedValidationError

API = "https://haveibeenpwned.com/api/v3"
MAX_BREACHES_BYTES = 16 * 1024 * 1024
MAX_DOMAIN_BYTES = 16 * 1024 * 1024
MAX_BREACHES = 5_000
MAX_ACCOUNTS = 200_000
RECENT = timedelta(days=365)
RULE = "fuga-credenciais"
SCORE = {"P2": 70.0, "P3": 50.0, "P4": 30.0}

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True, slots=True)
class Breach:
    name: str
    title: str
    when: date
    passwords: bool  # a fuga incluiu palavras-passe (em claro ou hash)


@dataclass(frozen=True, slots=True)
class Leak:
    accounts: int
    breaches: tuple[tuple[Breach, int], ...]  # fuga e contas afetadas, mais recente primeiro
    tier: str


def _clean(text: object, limit: int) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def _json(raw: bytes, limit: int) -> Any:
    if len(raw) > limit:
        raise FeedValidationError("resposta do HIBP acima do limite de tamanho")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise FeedValidationError("resposta do HIBP não é JSON válido") from None


def parse_breaches(raw: bytes) -> dict[str, Breach]:
    """Catálogo público de fugas (GET /breaches, sem chave)."""
    data = _json(raw, MAX_BREACHES_BYTES)
    if not isinstance(data, list) or not 0 < len(data) <= MAX_BREACHES:
        raise FeedValidationError("catálogo do HIBP com formato inesperado")
    out: dict[str, Breach] = {}
    for item in data:
        if not isinstance(item, dict):
            raise FeedValidationError("entrada do catálogo do HIBP inválida")
        name, when, classes = item.get("Name"), item.get("BreachDate"), item.get("DataClasses")
        if not (isinstance(name, str) and _NAME.match(name)):
            raise FeedValidationError("nome de fuga inválido no HIBP")
        if not (isinstance(when, str) and _DATE.match(when)):
            raise FeedValidationError("data de fuga inválida no HIBP")
        if not (isinstance(classes, list) and all(isinstance(c, str) for c in classes)):
            raise FeedValidationError("tipos de dados inválidos no HIBP")
        try:
            day = date.fromisoformat(when)
        except ValueError:
            raise FeedValidationError("data de fuga inválida no HIBP") from None
        out[name] = Breach(
            name=name,
            title=_clean(item.get("Title") or name, 128),
            when=day,
            passwords="Passwords" in classes,
        )
    return out


def parse_domain(raw: bytes) -> dict[str, tuple[str, ...]]:
    """Pesquisa por domínio: conta (parte antes do @) -> nomes das fugas. Sem dados
    (404 ou corpo vazio) é um domínio sem contas em fugas."""
    if not raw.strip():
        return {}
    data = _json(raw, MAX_DOMAIN_BYTES)
    if not isinstance(data, dict) or len(data) > MAX_ACCOUNTS:
        raise FeedValidationError("pesquisa por domínio do HIBP com formato inesperado")
    out: dict[str, tuple[str, ...]] = {}
    for alias, names in data.items():
        if not isinstance(alias, str) or not isinstance(names, list):
            raise FeedValidationError("pesquisa por domínio do HIBP com formato inesperado")
        if not all(isinstance(n, str) and _NAME.match(n) for n in names):
            raise FeedValidationError("nome de fuga inválido no HIBP")
        out[alias] = tuple(names)
    return out


def assess(
    found: dict[str, tuple[str, ...]], catalog: dict[str, Breach], today: date
) -> Leak | None:
    """P2 se houve palavras-passe numa fuga do último ano; P3 com palavras-passe mais
    antigas; P4 se as fugas só tinham outros dados (email, nome, telefone)."""
    if not found:
        return None
    per_breach: dict[str, int] = {}
    for names in found.values():
        for name in set(names):
            per_breach[name] = per_breach.get(name, 0) + 1
    known = [(catalog[n], c) for n, c in per_breach.items() if n in catalog]
    known.sort(key=lambda bc: (bc[0].when, bc[0].name), reverse=True)
    if any(b.passwords and today - b.when <= RECENT for b, _ in known):
        tier = "P2"
    elif any(b.passwords for b, _ in known):
        tier = "P3"
    else:
        tier = "P4"
    return Leak(accounts=len(found), breaches=tuple(known), tier=tier)


def rationale(domain: str, leak: Leak) -> list[str]:
    noun = "conta" if leak.accounts == 1 else "contas"
    lines = [
        f"{leak.accounts} {noun} de {domain} aparecem em fugas de dados públicas (Have I "
        "Been Pwned).",
    ]
    for breach, count in leak.breaches[:5]:
        what = "com palavras-passe" if breach.passwords else "sem palavras-passe"
        lines.append(f"{breach.title} ({breach.when.isoformat()}, {what}): {count} {noun}.")
    lines.append(
        "Correção: mudar as palavras-passe dessas contas, ativar MFA em todas e não repetir "
        "palavras-passe entre serviços. A lista de contas está no painel do HIBP."
    )
    return lines


def dedup_key(org: uuid.UUID, domain_id: uuid.UUID) -> str:
    raw = "|".join(map(str, (org, domain_id, RULE, "hibp")))
    return hashlib.sha256(raw.encode()).hexdigest()
