"""Do domínio verificado ao plano assinado.

O Orquestrador é o único componente com a chave privada. Decide, por par (hostname, IP),
o estado de autorização com ``netpolicy.decide`` e atribui ferramentas por estado:

* ACTIVE: descoberta de portas, identificação de serviços e nuclei;
* PASSIVE: apenas uma sonda HTTP leve (httpx), sem varrimento de portas;
* NONE: fica fora do plano e o motivo é devolvido para o relatório.
"""

from __future__ import annotations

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
from perimetro.orchestrator.resolution import Resolver, confirmed_ptr_names

TOOLS_BY_STATE: dict[AuthorizationState, tuple[Tool, ...]] = {
    AuthorizationState.ACTIVE: (Tool.NAABU, Tool.NMAP, Tool.HTTPX, Tool.NUCLEI),
    AuthorizationState.PASSIVE: (Tool.HTTPX,),
}
MAX_HOSTNAMES = 512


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


def plan_job(  # noqa: PLR0913 - argumentos só por nome
    *,
    policy: ScopePolicy,
    hostnames: Iterable[str],
    resolver: Resolver,
    key: SigningKey,
    job_id: uuid.UUID,
    org_id: uuid.UUID,
    parameters: ScanParameters | None = None,
    ttl: timedelta = timedelta(hours=1),
    now: datetime | None = None,
) -> PlannedJob | None:
    """Devolve o plano assinado, ou None se nenhum alvo for autorizado."""
    names, skipped = _candidates(policy, hostnames)
    targets: list[Target] = []
    for host in names:
        resolution = resolver.resolve(host)
        if not resolution.ips:
            skipped.append(Skipped(host, None, "sem registos A/AAAA"))
            continue
        for ip in resolution.ips:
            decision = decide(
                policy,
                host,
                ip,
                cname_chain=resolution.cname_chain,
                confirmed_ptr_names=confirmed_ptr_names(resolver, ip),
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
