"""Data de expiração dos domínios verificados, por RDAP (RFC 9082/9083, ADR 0047).

O servidor RDAP de cada TLD vem do ficheiro de bootstrap da IANA (RFC 9224,
https://data.iana.org/rdap/dns.json). Nem todos os ccTLD têm RDAP: um domínio cujo TLD
não aparece no bootstrap fica sem verificação (registado no log, sem achado).

Tudo o que vem da IANA e dos registos é tratado como dados de terceiros: esquema estrito,
só servidores https, teto de tamanho e datas validadas.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from perimetro.core.errors import FeedValidationError

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024
MAX_DOMAIN_BYTES = 512 * 1024
RULE = "dominio-a-expirar"
WARN = timedelta(days=60)
# Dias até expirar -> prioridade: a última semana (ou já expirado) é P1, o último mês P2.
TIERS = ((timedelta(days=7), "P1"), (timedelta(days=30), "P2"), (WARN, "P3"))
SCORE = {"P1": 90.0, "P2": 70.0, "P3": 50.0}


@dataclass(frozen=True, slots=True)
class Expiry:
    expires: datetime
    tier: str | None  # None: longe de expirar


def _json(raw: bytes, limit: int, what: str) -> Any:
    if len(raw) > limit:
        raise FeedValidationError(f"{what} acima do limite de tamanho")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise FeedValidationError(f"{what} não é JSON válido") from None


def parse_bootstrap(raw: bytes) -> dict[str, str]:
    """TLD (ou sufixo com pontos) -> URL base https do servidor RDAP."""
    data = _json(raw, MAX_BOOTSTRAP_BYTES, "bootstrap RDAP")
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, list) or not services:
        raise FeedValidationError("bootstrap RDAP com formato inesperado")
    out: dict[str, str] = {}
    for entry in services:
        if not (isinstance(entry, list) and len(entry) == 2):
            raise FeedValidationError("entrada do bootstrap RDAP inválida")
        tlds, urls = entry
        if not (isinstance(tlds, list) and isinstance(urls, list)):
            raise FeedValidationError("entrada do bootstrap RDAP inválida")
        https = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
        if not https:
            continue  # só http: não se usa
        base = https[0] if https[0].endswith("/") else https[0] + "/"
        for tld in tlds:
            if isinstance(tld, str) and tld and len(tld) <= 63 + 64:
                out[tld.lower().strip(".")] = base
    if not out:
        raise FeedValidationError("bootstrap RDAP sem servidores https")
    return out


def server_for(domain: str, bootstrap: dict[str, str]) -> str | None:
    """O sufixo mais comprido do domínio que tem servidor (com.pt antes de pt)."""
    labels = domain.lower().strip(".").split(".")
    for i in range(1, len(labels)):
        base = bootstrap.get(".".join(labels[i:]))
        if base:
            return base
    return None


def domain_url(base: str, domain: str) -> str:
    return f"{base}domain/{domain.lower().strip('.')}"


def parse_expiry(raw: bytes) -> datetime | None:
    """Data do evento "expiration" da resposta RDAP; None se o registo não a publica."""
    data = _json(raw, MAX_DOMAIN_BYTES, "resposta RDAP")
    events = data.get("events") if isinstance(data, dict) else None
    if events is None:
        return None
    if not isinstance(events, list):
        raise FeedValidationError("eventos RDAP com formato inesperado")
    for event in events[:64]:
        if isinstance(event, dict) and event.get("eventAction") == "expiration":
            when = event.get("eventDate")
            if not isinstance(when, str) or len(when) > 40:
                raise FeedValidationError("data de expiração RDAP inválida")
            try:
                parsed = datetime.fromisoformat(when.replace("Z", "+00:00"))
            except ValueError:
                raise FeedValidationError("data de expiração RDAP inválida") from None
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def assess(expires: datetime, now: datetime) -> Expiry:
    left = expires - now
    for limit, tier in TIERS:
        if left <= limit:
            return Expiry(expires, tier)
    return Expiry(expires, None)


def rationale(domain: str, found: Expiry, now: datetime) -> list[str]:
    days = (found.expires - now).days
    when = found.expires.date().isoformat()
    state = f"expirou em {when}" if days < 0 else f"expira em {when} ({days} dias)"
    return [
        f"O registo do domínio {domain} {state}, segundo o RDAP do registo.",
        "Um domínio expirado deixa de resolver (site e email param) e pode ser registado "
        "por outra pessoa, que passa a receber o email da empresa.",
        "Correção: renovar no registrar e ativar a renovação automática, com um contacto "
        "de faturação que não dependa desse domínio.",
    ]


def dedup_key(org: uuid.UUID, domain_id: uuid.UUID) -> str:
    raw = "|".join(map(str, (org, domain_id, RULE, "rdap")))
    return hashlib.sha256(raw.encode()).hexdigest()
