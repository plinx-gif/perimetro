"""Motor de priorização explicável.

Ordem de decisão: exploração real (KEV) > probabilidade de exploração (EPSS) >
gravidade (CVSS). Os escalões são regras; a pontuação de 0 a 100 só ordena achados
dentro do mesmo escalão. Uma CVE no KEV nunca desce de P1, seja qual for a pontuação.
Cada resultado inclui ``rationale``, frases em linguagem simples que o painel mostra.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import StrEnum

EPSS_URGENT = 0.10
CVSS_HIGH = 7.0


class Exposure(StrEnum):
    ADMIN = "admin"  # painéis de administração, VPN, RDP, SSH
    WEB = "web"
    OTHER = "other"


EXPOSURE_WEIGHT = {Exposure.ADMIN: 1.0, Exposure.WEB: 0.6, Exposure.OTHER: 0.3}

ADMIN_PORTS = frozenset({22, 23, 3389, 5900, 5985, 5986, 8443, 9090, 10000})
WEB_PORTS = frozenset({80, 443, 8000, 8008, 8080, 8888})


def exposure_for_port(port: int) -> Exposure:
    if port in ADMIN_PORTS:
        return Exposure.ADMIN
    return Exposure.WEB if port in WEB_PORTS else Exposure.OTHER


class Confidence(StrEnum):
    POTENTIAL = "potencial"  # só versão aproximada num banner
    DETECTED = "detetado"  # versão exata ou CPE
    VALIDATED = "validado"  # confirmado por template com prova


class NonCveRule(StrEnum):
    ADMIN_NO_AUTH = "admin_sem_autenticacao"
    CERT_EXPIRED = "certificado_expirado"
    SENSITIVE_FILE = "ficheiro_sensivel_exposto"
    INSECURE_CONFIG = "configuracao_insegura"  # template sem CVE, gravidade alta/crítica
    HARDENING = "endurecimento"  # template sem CVE, gravidade baixa/média


NON_CVE_TIER = {
    NonCveRule.ADMIN_NO_AUTH: "P1",
    NonCveRule.SENSITIVE_FILE: "P1",
    NonCveRule.CERT_EXPIRED: "P2",
    NonCveRule.INSECURE_CONFIG: "P3",
    NonCveRule.HARDENING: "P4",
}
TIER_DEADLINE_DAYS = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}


@dataclass(frozen=True, slots=True)
class Weights:
    epss: float = 0.45
    cvss: float = 0.25
    exposure: float = 0.20
    criticality: float = 0.10

    def __post_init__(self) -> None:
        values = (self.epss, self.cvss, self.exposure, self.criticality)
        if any(not 0 <= v <= 1 for v in values) or not math.isclose(sum(values), 1.0):
            raise ValueError("os pesos têm de estar entre 0 e 1 e somar 1")


@dataclass(frozen=True, slots=True)
class FindingInput:
    cve: str | None
    exposure: Exposure
    confidence: Confidence
    internet_exposed: bool = True
    in_kev: bool = False
    kev_date_added: str | None = None
    kev_ransomware: bool = False
    epss: float | None = None
    cvss: float | None = None
    cvss_version: str | None = None
    asset_criticality: float = 0.5
    non_cve_rule: NonCveRule | None = None

    def __post_init__(self) -> None:
        if self.epss is not None and not 0 <= self.epss <= 1:
            raise ValueError("EPSS tem de estar entre 0 e 1")
        if self.cvss is not None and not 0 <= self.cvss <= 10:
            raise ValueError("CVSS tem de estar entre 0 e 10")
        if not 0 <= self.asset_criticality <= 1:
            raise ValueError("criticidade tem de estar entre 0 e 1")
        if self.cve is None and self.non_cve_rule is None:
            raise ValueError("um achado precisa de CVE ou de uma regra sem CVE")


@dataclass(frozen=True, slots=True)
class Priority:
    tier: str
    score: float
    deadline_days: int
    needs_confirmation: bool
    rationale: tuple[str, ...] = field(default=())


def _score(f: FindingInput, w: Weights) -> float:
    e = f.epss or 0.0
    c = (f.cvss or 0.0) / 10
    raw = w.epss * e + w.cvss * c + w.exposure * EXPOSURE_WEIGHT[f.exposure]
    raw += w.criticality * f.asset_criticality
    return round(100 * raw, 1)


def prioritize(f: FindingInput, weights: Weights | None = None) -> Priority:
    w = weights or Weights()
    why: list[str] = []
    if f.in_kev or f.kev_ransomware:
        tier = "P1"
        since = f" desde {f.kev_date_added}" if f.kev_date_added else ""
        why.append(f"{f.cve} está no catálogo CISA KEV{since}: é explorada ativamente.")
        if f.kev_ransomware:
            why.append("Está associada a campanhas de ransomware.")
    elif f.non_cve_rule is not None:
        tier = NON_CVE_TIER[f.non_cve_rule]
        why.append(f"Regra sem CVE: {f.non_cve_rule.value.replace('_', ' ')}.")
    elif f.epss is not None and f.epss >= EPSS_URGENT and f.internet_exposed:
        tier = "P2"
        why.append(f"Probabilidade de exploração (EPSS) de {f.epss:.0%} em 30 dias.")
    elif f.cvss is not None and f.cvss >= CVSS_HIGH:
        tier = "P3"
        why.append(f"Gravidade alta (CVSS {f.cvss_version or ''} {f.cvss:.1f}).".replace("  ", " "))
    else:
        tier = "P4"
        why.append("Sem exploração conhecida nem gravidade alta.")

    if f.internet_exposed:
        why.append("O serviço está exposto à Internet.")
    needs_confirmation = f.confidence is Confidence.POTENTIAL
    if needs_confirmation:
        why.append("Deteção baseada só na versão: confirmar antes de agir.")
    elif f.confidence is Confidence.VALIDATED:
        why.append("Confirmado por um teste com prova.")
    return Priority(
        tier=tier,
        score=_score(f, w),
        deadline_days=TIER_DEADLINE_DAYS[tier],
        needs_confirmation=needs_confirmation,
        rationale=tuple(why),
    )


def sort_key(p: Priority) -> tuple[str, float]:
    """P1 antes de P2; dentro do escalão, maior pontuação primeiro."""
    return (p.tier, -p.score)
