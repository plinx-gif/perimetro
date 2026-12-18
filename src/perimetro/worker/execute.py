"""Execução de um passo de um plano num worker da zona de scan.

O worker trata o plano e o DNS como não confiáveis até prova em contrário:

1. verifica a assinatura, o esquema, a validade e o key_id do plano (só tem chaves
   públicas: não consegue criar nem alterar planos);
2. reclama o nonce do par (plano, ferramenta): o mesmo passo não corre duas vezes;
3. só corre ferramentas do seu papel (descoberta, portas, web, vulnerabilidades);
4. revalida cada alvo antes de o tocar: o IP do plano tem de continuar a ser uma das
   respostas DNS do nome (proteção contra DNS rebinding entre o plano e a execução) e
   nunca pode ser um IP proibido fora do modo lab.

Mesmo que este código seja contornado (worker comprometido), o nftables da zona de scan
só deixa sair tráfego para IP de planos válidos (ADR 0006): esta é a segunda camada,
não a única.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from perimetro.core.errors import InvalidTargetError, ManifestError, ScanOutputError
from perimetro.core.manifest import Keyring, Manifest, NonceStore, Target, Tool, verify
from perimetro.core.netpolicy import is_forbidden_ip, parse_ip
from perimetro.core.nonces import NoRevocations, RevocationStore
from perimetro.orchestrator.resolution import Resolver
from perimetro.scanners import commands
from perimetro.scanners.commands import Command
from perimetro.scanners.runner import RunResult


class WorkerRole(StrEnum):
    PORTS = "ports"
    WEB = "web"
    VULN = "vuln"


ROLE_TOOLS: Mapping[WorkerRole, frozenset[Tool]] = {
    WorkerRole.PORTS: frozenset({Tool.NMAP}),
    WorkerRole.WEB: frozenset({Tool.HTTPX}),
    WorkerRole.VULN: frozenset({Tool.NUCLEI, Tool.JSSCAN}),
}

_BUILDERS: Mapping[Tool, Callable[[Manifest, str, str], Command]] = {
    Tool.NMAP: commands.nmap_service_scan,
    Tool.HTTPX: commands.httpx_probe,
    Tool.NUCLEI: commands.nuclei_scan,
    Tool.JSSCAN: commands.jsscan_probe,
}

Runner = Callable[[Command], RunResult]


class StepError(Exception):
    """O passo foi recusado por inteiro (plano inválido, papel errado, replay)."""


@dataclass(frozen=True, slots=True)
class TargetOutcome:
    hostname: str
    ip: str
    ran: bool
    reason: str
    result: RunResult | None = None


@dataclass(frozen=True, slots=True)
class StepReport:
    job_id: str
    org_id: str
    tool: Tool
    outcomes: tuple[TargetOutcome, ...]


def _revalidate(manifest: Manifest, target: Target, resolver: Resolver) -> str | None:
    """Motivo para não tocar no alvo, ou None se continua válido."""
    ip = parse_ip(target.ip)
    if is_forbidden_ip(ip) and not manifest.lab_mode:
        return "IP proibido"
    current = resolver.resolve(target.hostname)
    if ip not in current.ips:
        return "DNS mudou desde o plano (possível rebinding)"
    return None


def execute_step(  # noqa: PLR0913 - argumentos só por nome
    *,
    token: str,
    tool: Tool,
    role: WorkerRole,
    keyring: Keyring,
    nonces: NonceStore,
    resolver: Resolver,
    runner: Runner,
    revocations: RevocationStore | None = None,
    allow_lab: bool = False,
    now: datetime | None = None,
    resumed: Callable[[str], bool] | None = None,
) -> StepReport:
    """Executa um passo. ``allow_lab`` vem da configuração local do worker (nunca do
    plano): um plano em modo lab, mesmo assinado, é recusado num worker de produção."""
    revoked = revocations or NoRevocations()
    if tool not in ROLE_TOOLS[role]:
        raise StepError(f"o papel {role} não pode executar {tool}")
    try:
        manifest = verify(token, keyring, nonces, now=now, consume=False)
    except ManifestError as exc:
        raise StepError("plano recusado") from exc
    if manifest.lab_mode and not allow_lab:
        raise StepError("plano em modo lab recusado: este worker não é de laboratório")
    if revoked.is_revoked(manifest.nonce):
        raise StepError("plano revogado")
    remaining = max(1, manifest.expires_at - int((now or datetime.now(UTC)).timestamp()))
    step_key = f"{manifest.nonce}:{tool.value}"
    # ``resumed``: só para mensagens da lista em curso do próprio worker (ADR 0050). O
    # passo já foi reclamado por ele antes de morrer e nunca chegou a ter resultado.
    if not nonces.claim(step_key, remaining + 60) and not (resumed and resumed(step_key)):
        raise StepError("passo já executado para este plano (replay)")

    outcomes: list[TargetOutcome] = []
    for target in manifest.targets:
        if tool not in target.tools:
            continue
        # Kill switch: a revogação é verificada antes de cada alvo, não só no início.
        if revoked.is_revoked(manifest.nonce):
            outcomes.append(
                TargetOutcome(target.hostname, target.ip, ran=False, reason="plano revogado")
            )
            continue
        reason = _revalidate(manifest, target, resolver)
        if reason is not None:
            outcomes.append(TargetOutcome(target.hostname, target.ip, ran=False, reason=reason))
            continue
        try:
            command = _BUILDERS[tool](manifest, target.hostname, target.ip)
            result = runner(command)
        except (InvalidTargetError, ScanOutputError) as exc:
            outcomes.append(
                TargetOutcome(target.hostname, target.ip, ran=False, reason=str(exc)[:200])
            )
            continue
        outcomes.append(
            TargetOutcome(target.hostname, target.ip, ran=True, reason="ok", result=result)
        )
    return StepReport(
        job_id=manifest.job_id, org_id=manifest.org_id, tool=tool, outcomes=tuple(outcomes)
    )
