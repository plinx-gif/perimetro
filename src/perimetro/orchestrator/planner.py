"""Do domínio verificado ao plano assinado.

O Orquestrador é o único componente com a chave privada. Decide, por par (hostname, IP),
o estado de autorização com ``netpolicy.decide`` e atribui ferramentas por estado:

* ACTIVE: descoberta de portas, identificação de serviços e nuclei;
* PASSIVE: apenas uma sonda HTTP leve (httpx), sem varrimento de portas;
* NONE: fica fora do plano e o motivo é devolvido para o relatório.

Antes de planear, o TXT de verificação é consultado outra vez: um domínio que expirou e
foi registado por outra pessoa, ou cujo TXT foi retirado, deixa de ser analisado.
Domínios com DNS wildcard têm um teto de nomes por IP wildcard, para que um ``*``
não transforme um scan em milhares de alvos.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from perimetro.core.domain import is_within_scope, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.core.manifest import (
    MAX_TARGETS,
    ScanParameters,
    SigningKey,
    Target,
    Tool,
    build_manifest,
    sign,
)
from perimetro.core.netpolicy import AuthorizationState, ScopePolicy, decide
from perimetro.core.verification import (
    TxtLookup,
    VerificationChallenge,
    VerificationStatus,
    check_challenge,
)
from perimetro.orchestrator.resolution import Resolver, confirmed_ptr_names

TOOLS_BY_STATE: dict[AuthorizationState, tuple[Tool, ...]] = {
    # naabu fica fora do MVP (ADR 0010): o nmap -sT faz a descoberta de portas.
    AuthorizationState.ACTIVE: (Tool.NMAP, Tool.HTTPX, Tool.NUCLEI, Tool.JSSCAN),
    AuthorizationState.PASSIVE: (Tool.HTTPX,),
}
MAX_HOSTNAMES = 512
MAX_NAMES_PER_WILDCARD_IP = 8
WILDCARD_PROBES = 2


class PlanningError(Exception):
    """O scan não pode ser planeado (por exemplo, verificação TXT já não é válida)."""


@dataclass(frozen=True, slots=True)
class Skipped:
    hostname: str
    ip: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class PlannedJob:
    token: str
    targets: tuple[Target, ...]
    skipped: tuple[Skipped, ...]
    expires_at: int


def _candidates(policy: ScopePolicy, hostnames: Iterable[str]) -> tuple[list[str], list[Skipped]]:
    names: list[str] = []
    skipped: list[Skipped] = []
    for raw in hostnames:
        try:
            host = normalize_hostname(raw)
        except InvalidDomainError:
            skipped.append(Skipped(str(raw)[:253], None, "hostname inválido"))
            continue
        # Fora do âmbito nem chega a ser resolvido: o Orquestrador não faz consultas DNS
        # a nomes arbitrários escolhidos por um cliente.
        if not is_within_scope(host, policy.verified_scope):
            skipped.append(Skipped(host, None, "hostname fora do âmbito verificado"))
            continue
        names.append(host)
    unique = list(dict.fromkeys(names))
    if len(unique) > MAX_HOSTNAMES:
        skipped.extend(
            Skipped(h, None, "limite de nomes por plano") for h in unique[MAX_HOSTNAMES:]
        )
        unique = unique[:MAX_HOSTNAMES]
    return unique, skipped


def _wildcard_ips(resolver: Resolver, scope: str) -> frozenset[str]:
    """IP devolvidos para nomes aleatórios do âmbito (vazio se não houver wildcard)."""
    found: set[str] = set()
    for _ in range(WILDCARD_PROBES):
        probe = f"perimetro-wc-{secrets.token_hex(8)}.{scope}"
        found.update(str(ip) for ip in resolver.resolve(probe).ips)
    return frozenset(found)


def require_current_verification(
    policy: ScopePolicy, challenge: VerificationChallenge, txt_lookup: TxtLookup
) -> None:
    if challenge.domain != policy.verified_scope:
        raise PlanningError("o desafio não corresponde ao âmbito do plano")
    status = check_challenge(challenge, txt_lookup)
    if status is not VerificationStatus.VERIFIED:
        raise PlanningError(f"verificação TXT já não é válida ({status.value})")


def plan_job(  # noqa: PLR0913 - argumentos só por nome
    *,
    policy: ScopePolicy,
    challenge: VerificationChallenge,
    txt_lookup: TxtLookup,
    hostnames: Iterable[str],
    resolver: Resolver,
    key: SigningKey,
    job_id: uuid.UUID,
    org_id: uuid.UUID,
    parameters: ScanParameters | None = None,
    ttl: timedelta = timedelta(hours=1),
    now: datetime | None = None,
) -> PlannedJob | None:
    """Devolve o plano assinado, ou None se nenhum alvo for autorizado.

    Levanta PlanningError se a verificação TXT do domínio já não for válida.
    """
    require_current_verification(policy, challenge, txt_lookup)
    names, skipped = _candidates(policy, hostnames)
    wildcard = _wildcard_ips(resolver, policy.verified_scope)
    per_wildcard_ip: dict[str, int] = {}
    targets: list[Target] = []
    for host in names:
        resolution = resolver.resolve(host)
        if not resolution.ips:
            skipped.append(Skipped(host, None, "sem registos A/AAAA"))
            continue
        for ip in resolution.ips:
            if str(ip) in wildcard:
                count = per_wildcard_ip.get(str(ip), 0)
                if count >= MAX_NAMES_PER_WILDCARD_IP:
                    skipped.append(Skipped(host, str(ip), "DNS wildcard: teto de nomes por IP"))
                    continue
                per_wildcard_ip[str(ip)] = count + 1
            decision = decide(
                policy,
                host,
                ip,
                cname_chain=resolution.cname_chain,
                confirmed_ptr_names=confirmed_ptr_names(resolver, ip, policy.verified_scope),
            )
            if decision.state is AuthorizationState.NONE:
                skipped.append(Skipped(host, str(ip), decision.reason))
                continue
            if len(targets) >= MAX_TARGETS:
                skipped.append(Skipped(host, str(ip), "limite de alvos por plano"))
                continue
            targets.append(
                Target(
                    hostname=host,
                    ip=str(ip),
                    state=decision.state,
                    tools=TOOLS_BY_STATE[decision.state],
                )
            )
    if not targets:
        return None
    manifest = build_manifest(
        key_id=key.key_id,
        job_id=str(job_id),
        org_id=str(org_id),
        scope=policy.verified_scope,
        targets=targets,
        parameters=parameters,
        ttl=ttl,
        lab_mode=policy.lab_mode,
        now=now,
    )
    return PlannedJob(
        token=sign(manifest, key),
        targets=manifest.targets,
        skipped=tuple(skipped),
        expires_at=manifest.expires_at,
    )
