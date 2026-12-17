"""Controlador de egress da zona de scan.

Único componente com CAP_NET_ADMIN, e só isso: corre na rede do anfitrião para alterar
os conjuntos nftables da tabela ``inet perimetro_scan``. Não tem acesso à base de dados,
ao broker da API nem ao socket Docker.

Recebe planos assinados e verifica-os por conta própria (não confia em quem os entrega).
Para cada par (worker, IP do alvo) do plano acrescenta um elemento ``origem . destino``
a ``@allowed_v4`` ou ``@allowed_v6``, conforme a família do alvo, com expiração igual ao
fim da validade do plano: cada worker só chega aos IP das ferramentas que executa (o nmap
não abre caminho ao nuclei e vice-versa), e quando o plano expira o kernel retira a
permissão sozinho, mesmo que o controlador tenha morrido (ADR 0021). Um alvo IPv6 usa o
endereço IPv6 fixo do mesmo worker (ADR 0042); sem endereços IPv6 configurados, os alvos
IPv6 não abrem egress e ficam contados em ``skipped_v6``.

O lote nftables é gerado a partir de objetos ``ipaddress`` já validados e aplicado por
``nft -f -`` sem shell, numa transação atómica: ou entram todos os IP, ou nenhum.
"""

from __future__ import annotations

# Executa só /usr/sbin/nft, com argv fixo e sem shell.
import subprocess  # nosec B404
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from perimetro.core.errors import InvalidTargetError, ManifestError
from perimetro.core.manifest import (
    ACTIVE_TOOLS,
    Keyring,
    Manifest,
    MemoryNonceStore,
    NonceStore,
    Tool,
    verify,
)
from perimetro.core.netpolicy import is_forbidden_ip, parse_ip

TABLE = "inet perimetro_scan"
NFT = "/usr/sbin/nft"
MIN_TIMEOUT_SECONDS = 1


class EgressError(Exception):
    """Plano recusado ou falha ao aplicar as regras."""


IP_COOLDOWN_SECONDS = 24 * 3600


class CooldownStore(Protocol):
    def claim(self, nonce: str, ttl_seconds: int) -> bool: ...


def _parse_addresses(raw: str, version: int, var: str) -> dict[Tool, str]:
    out: dict[Tool, str] = {}
    for item in raw.split(","):
        name, sep, value = item.strip().partition("=")
        if not sep:
            raise EgressError(f"{var} mal formado")
        try:
            tool = Tool(name.strip())
        except ValueError:
            raise EgressError(f"ferramenta desconhecida em {var}") from None
        try:
            ip = parse_ip(value)
        except InvalidTargetError:
            raise EgressError(f"IP inválido em {var}") from None
        if ip.version != version or tool in out:
            raise EgressError(f"{var} inválido")
        out[tool] = str(ip)
    if not out:
        raise EgressError(f"{var} vazio")
    return out


@dataclass(frozen=True, slots=True)
class WorkerAddresses:
    """IP fixos (na bridge da zona de scan) do worker que executa cada ferramenta, um por
    família. ``by_tool_v6`` vazio desliga o IPv6 na zona de scan."""

    by_tool: Mapping[Tool, str] = field(default_factory=dict)
    by_tool_v6: Mapping[Tool, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: str, raw_v6: str = "") -> WorkerAddresses:
        """Formato ``nmap=172.31.250.11,httpx=172.31.250.12,nuclei=172.31.250.13,...``;
        o IPv6 tem o mesmo formato e tem de cobrir exatamente as mesmas ferramentas."""
        v4 = _parse_addresses(raw, 4, "PERIMETRO_WORKER_IPS")
        if not raw_v6.strip():
            return cls(v4)
        v6 = _parse_addresses(raw_v6, 6, "PERIMETRO_WORKER_IPS6")
        if set(v6) != set(v4):
            raise EgressError("PERIMETRO_WORKER_IPS6 não cobre as mesmas ferramentas")
        return cls(v4, v6)

    @property
    def ipv6(self) -> bool:
        return bool(self.by_tool_v6)

    def source(self, tool: Tool, version: int) -> str:
        return (self.by_tool if version == 4 else self.by_tool_v6)[tool]

    def sources(self, version: int) -> list[str]:
        return sorted(set((self.by_tool if version == 4 else self.by_tool_v6).values()))


@dataclass(frozen=True, slots=True)
class Grant:
    job_id: str
    pairs: tuple[tuple[str, str], ...]  # (IP do worker, IP do alvo)
    timeout_seconds: int
    cooldown_refused: tuple[str, ...] = ()
    skipped_v6: tuple[str, ...] = ()

    @property
    def targets(self) -> tuple[str, ...]:
        return tuple(sorted({dst for _, dst in self.pairs}))


def _cooldown_key(ip: str) -> str:
    # Chave independente do tenant: limita o tráfego ativo contra um IP, venha de que
    # organização vier (duas organizações não conseguem somar scans contra a mesma vítima).
    return f"ipcooldown:{parse_ip(ip).packed.hex()}"


def grant_for(  # noqa: PLR0913 - argumentos só por nome
    manifest: Manifest,
    now: datetime | None = None,
    *,
    workers: WorkerAddresses,
    cooldown: CooldownStore | None = None,
    cooldown_seconds: int = IP_COOLDOWN_SECONDS,
    allow_lab: bool = False,
) -> Grant:
    """Calcula a permissão de egress de um plano já verificado: um par (worker, alvo) por
    ferramenta do alvo.

    IP com ferramentas ativas só entram se não tiverem tido scan ativo nas últimas 24 h
    (``cooldown``). IP só com sonda passiva não contam para o limite.
    """
    current = int((now or datetime.now(UTC)).timestamp())
    timeout = manifest.expires_at - current
    if timeout < MIN_TIMEOUT_SECONDS:
        raise EgressError("plano expirado")
    if manifest.lab_mode and not allow_lab:
        raise EgressError("plano em modo lab recusado fora do laboratório")
    # Verificar antes de reservar o cooldown: um plano recusado não pode gastar a janela.
    if any(tool not in workers.by_tool for t in manifest.targets for tool in t.tools):
        raise EgressError("ferramenta do plano sem worker configurado")
    pairs: set[tuple[str, str]] = set()
    refused: list[str] = []
    skipped_v6: list[str] = []
    claimed: set[str] = set()
    for target in manifest.targets:
        ip = parse_ip(target.ip)
        # Defesa em profundidade: mesmo com assinatura válida, nunca abrir destinos não
        # públicos fora do modo lab. O bloqueio estático do nftables vem antes, de qualquer
        # forma.
        if is_forbidden_ip(ip) and not manifest.lab_mode:
            raise EgressError("plano contém IP proibido")
        dst = str(ip)
        if ip.version == 6 and not workers.ipv6:
            if dst not in skipped_v6:
                skipped_v6.append(dst)
            continue
        if dst in refused:
            continue
        active = bool(set(target.tools) & ACTIVE_TOOLS)
        if (
            active
            and dst not in claimed
            and cooldown is not None
            and not cooldown.claim(_cooldown_key(dst), cooldown_seconds)
        ):
            refused.append(dst)
            continue
        if active:
            claimed.add(dst)
        pairs.update((workers.source(tool, ip.version), dst) for tool in target.tools)
    return Grant(
        job_id=manifest.job_id,
        pairs=tuple(sorted(pairs)),
        timeout_seconds=timeout,
        cooldown_refused=tuple(refused),
        skipped_v6=tuple(skipped_v6),
    )


def nft_revoke_batches(manifest: Manifest, workers: WorkerAddresses) -> list[str]:
    """Um lote por par: ``delete`` de um elemento ausente falha, e um par já expirado não
    pode impedir a remoção dos outros. Retira os pares de TODOS os workers para cada IP
    do plano: em caso de dúvida, cortar."""
    batches: list[str] = []
    for version in (4, 6) if workers.ipv6 else (4,):
        dsts = sorted(
            {str(ip) for t in manifest.targets if (ip := parse_ip(t.ip)).version == version}
        )
        batches += [
            f"delete element {TABLE} allowed_v{version} {{ {src} . {dst} }}\n"
            for dst in dsts
            for src in workers.sources(version)
        ]
    return batches


def nft_batch(grant: Grant) -> str:
    """Lote nftables. Os IP vêm de ``ipaddress`` (forma canónica), nunca de texto livre.
    Um só lote para as duas famílias: ``nft -f`` aplica-o numa transação."""
    lines = []
    for version in (4, 6):
        elements = ", ".join(
            f"{src} . {dst} timeout {grant.timeout_seconds}s"
            for src, dst in grant.pairs
            if parse_ip(dst).version == version
        )
        if elements:
            lines.append(f"add element {TABLE} allowed_v{version} {{ {elements} }}\n")
    return "".join(lines)


def apply_batch(batch: str) -> None:
    try:
        # argv fixo, sem shell; o lote vem de nft_batch (IP canónicos).
        subprocess.run(  # noqa: S603  # nosec B603
            [NFT, "-f", "-"],
            input=batch.encode("ascii"),
            capture_output=True,
            check=True,
            timeout=10,
            env={},
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        raise EgressError("falha ao aplicar regras nftables") from exc


def handle_plan(  # noqa: PLR0913 - argumentos só por nome
    token: str,
    keyring: Keyring,
    nonces: NonceStore,
    *,
    workers: WorkerAddresses,
    apply: Callable[[str], None] = apply_batch,
    cooldown: CooldownStore | None = None,
    allow_lab: bool = False,
    now: datetime | None = None,
) -> Grant:
    """Verifica o plano e abre o egress para os seus IP até ao fim da validade."""
    try:
        manifest = verify(token, keyring, nonces, now=now, consume=False)
    except ManifestError as exc:
        raise EgressError("plano recusado") from exc
    if manifest.lab_mode and not allow_lab:
        raise EgressError("plano em modo lab recusado fora do laboratório")
    remaining = manifest.expires_at - int((now or datetime.now(UTC)).timestamp())
    if remaining < MIN_TIMEOUT_SECONDS:
        raise EgressError("plano expirado")
    if not nonces.claim(f"{manifest.nonce}:egress", remaining + 60):
        raise EgressError("plano já aplicado")
    grant = grant_for(
        manifest, now, workers=workers, cooldown=cooldown or nonces, allow_lab=allow_lab
    )
    if grant.pairs:
        apply(nft_batch(grant))
    return grant


def revoke_plan(  # noqa: PLR0913 - argumentos só por nome
    token: str,
    keyring: Keyring,
    *,
    workers: WorkerAddresses,
    apply: Callable[[str], None] = apply_batch,
    mark_revoked: Callable[[str, int], None],
    now: datetime | None = None,
) -> Manifest:
    """Kill switch: retira os IP do plano da allowlist e marca o plano como revogado.

    Aceita planos já expirados (a revogação tem de funcionar sempre). Se outro plano
    válido usar o mesmo IP, também perde o acesso: em caso de dúvida, cortar.
    """
    try:
        manifest = verify(
            token, keyring, MemoryNonceStore(), now=now, consume=False, allow_expired=True
        )
    except ManifestError as exc:
        raise EgressError("pedido de revogação recusado") from exc
    mark_revoked(manifest.nonce, 3 * 3600)
    for batch in nft_revoke_batches(manifest, workers):
        try:
            apply(batch)
        except EgressError:
            continue  # par já expirado ou nunca concedido
    return manifest
