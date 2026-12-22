"""Verificações de TLS e cabeçalhos HTTP a partir da observação do httpx.

Funções puras: recebem o que o httpx viu (já validado pelo parser), o nome do plano e a
hora, e devolvem os problemas encontrados. Não fazem rede nem leem a BD.

Limite conhecido: a versão TLS é a negociada, isto é, a melhor que o servidor aceita.
Um servidor que aceita TLS 1.3 e também TLS 1.0 não é apanhado aqui; isso exige
enumerar versões (fica para uma verificação própria).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from perimetro.intel.scoring import NonCveRule
from perimetro.scanners.jsonl_parsers import HttpObservation

EXPIRY_WARNING = timedelta(days=30)
EXPIRY_URGENT = timedelta(days=7)
OLD_TLS = frozenset({"ssl30", "tls10", "tls11"})
MIN_HSTS_SECONDS = 15_552_000  # 180 dias (recomendação habitual: 1 ano)
_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?(\d{1,12})\"?\s*(?:;|$)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class WebIssue:
    rule: str  # identificador estável (entra na chave de deduplicação)
    name: str  # descrição curta em PT-PT
    rule_class: NonCveRule
    detail: str


def hostname_matches(hostname: str, names: tuple[str, ...]) -> bool:
    """Regras de RFC 6125: o asterisco só cobre um rótulo inteiro, à esquerda, e nunca
    o domínio de topo sozinho."""
    host = hostname.lower().rstrip(".")
    for name in names:
        pattern = name.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*.") and pattern.count(".") >= 2:
            suffix = pattern[1:]  # ".exemplo.pt"
            head = host[: -len(suffix)] if host.endswith(suffix) else ""
            if head and "." not in head:
                return True
    return False


def hsts_max_age(value: str) -> int | None:
    match = _MAX_AGE_RE.search(value)
    return int(match.group(1)) if match else None


def evaluate(obs: HttpObservation, hostname: str, now: datetime) -> list[WebIssue]:
    issues: list[WebIssue] = []
    tls = obs.tls
    if obs.scheme == "https" and tls is not None:
        if tls.not_after <= now:
            issues.append(
                WebIssue(
                    "tls-certificado-expirado",
                    "Certificado TLS expirado",
                    NonCveRule.CERT_EXPIRED,
                    f"expirou em {tls.not_after:%Y-%m-%d}",
                )
            )
        elif tls.not_after - now <= EXPIRY_WARNING:
            days = (tls.not_after - now).days
            issues.append(
                WebIssue(
                    "tls-certificado-a-expirar",
                    "Certificado TLS a expirar",
                    # Aviso antecipado (ADR 0047): P3 a 30 dias, P2 na última semana.
                    NonCveRule.CERT_EXPIRED
                    if tls.not_after - now <= EXPIRY_URGENT
                    else NonCveRule.INSECURE_CONFIG,
                    f"expira em {tls.not_after:%Y-%m-%d} ({days} dias)",
                )
            )
        if tls.self_signed:
            issues.append(
                WebIssue(
                    "tls-certificado-autoassinado",
                    "Certificado TLS autoassinado",
                    NonCveRule.INSECURE_CONFIG,
                    f"emitido por {tls.issuer_cn or '?'}",
                )
            )
        names = tls.subject_an or ((tls.subject_cn,) if tls.subject_cn else ())
        if not hostname_matches(hostname, names):
            issues.append(
                WebIssue(
                    "tls-nome-nao-coincide",
                    "Certificado TLS não cobre o nome",
                    NonCveRule.INSECURE_CONFIG,
                    f"{hostname} não está em {', '.join(names[:5]) or '(sem nomes)'}",
                )
            )
        if tls.version in OLD_TLS:
            issues.append(
                WebIssue(
                    "tls-versao-antiga",
                    "Versão TLS obsoleta",
                    NonCveRule.INSECURE_CONFIG,
                    f"versão negociada: {tls.version}",
                )
            )
    if obs.scheme == "https" and obs.status_code < 500:
        hsts = obs.headers.get("strict_transport_security")
        age = hsts_max_age(hsts) if hsts else None
        if age is None or age < MIN_HSTS_SECONDS:
            issues.append(
                WebIssue(
                    "http-hsts-em-falta",
                    "HSTS em falta ou curto",
                    NonCveRule.HARDENING,
                    "sem Strict-Transport-Security" if hsts is None else f"max-age={age}",
                )
            )
    if obs.status_code < 300 and "content_security_policy" not in obs.headers:
        issues.append(
            WebIssue(
                "http-csp-em-falta",
                "Content-Security-Policy em falta",
                NonCveRule.HARDENING,
                "página sem CSP",
            )
        )
    return issues
