"""Controlador de egress da zona de scan.

Único componente com CAP_NET_ADMIN, e só isso: corre na rede do anfitrião para alterar
os conjuntos nftables da tabela ``inet perimetro_scan``. Não tem acesso à base de dados,
ao broker da API nem ao socket Docker.

Recebe planos assinados e verifica-os por conta própria (não confia em quem os entrega).
Para cada IP do plano acrescenta um elemento a ``@allowed_v4``/``@allowed_v6`` com
expiração igual ao fim da validade do plano: quando o plano expira, o kernel retira a
permissão sozinho, mesmo que o controlador tenha morrido.

O lote nftables é gerado a partir de objetos ``ipaddress`` já validados e aplicado por
``nft -f -`` sem shell, numa transação atómica: ou entram todos os IP, ou nenhum.
"""

from __future__ import annotations

# Executa só /usr/sbin/nft, com argv fixo e sem shell.
import subprocess  # nosec B404
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from perimetro.core.errors import ManifestError
from perimetro.core.manifest import (
    ACTIVE_TOOLS,
    Keyring,
    Manifest,
    MemoryNonceStore,
    NonceStore,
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


@dataclass(frozen=True, slots=True)
class Grant:
    job_id: str
    ips_v4: tuple[str, ...]
    ips_v6: tuple[str, ...]
    timeout_seconds: int
    cooldown_refused: tuple[str, ...] = ()


def _cooldown_key(ip: str) -> str:
    # Chave independente do tenant: limita o tráfego ativo contra um IP, venha de que
    # organização vier (duas organizações não conseguem somar scans contra a mesma vítima).
    return f"ipcooldown:{parse_ip(ip).packed.hex()}"


def grant_for(
    manifest: Manifest,
    now: datetime | None = None,
    *,
    cooldown: CooldownStore | None = None,
    cooldown_seconds: int = IP_COOLDOWN_SECONDS,
    allow_lab: bool = False,
) -> Grant:
    """Calcula a permissão de egress de um plano já verificado.

    IP com ferramentas ativas só entram se não tiverem tido scan ativo nas últimas 24 h
    (``cooldown``). IP só com sonda passiva não contam para o limite.
    """
    current = int((now or datetime.now(UTC)).timestamp())
    timeout = manifest.expires_at - current
    if timeout < MIN_TIMEOUT_SECONDS:
        raise EgressError("plano expirado")
    if manifest.lab_mode and not allow_lab:
        raise EgressError("plano em modo lab recusado fora do laboratório")
    v4: list[str] = []
    v6: list[str] = []
    refused: list[str] = []
    for target in manifest.targets:
        ip = parse_ip(target.ip)
        # Defesa em profundidade: mesmo com assinatura válida, nunca abrir destinos não
        # públicos fora do modo lab. O bloqueio estático do nftables vem antes, de qualquer
        # forma; em modo lab os alvos ficam numa rede Docker interna que não passa por aqui.
        if is_forbidden_ip(ip) and not manifest.lab_mode:
            raise EgressError("plano contém IP proibido")
        dest = v4 if ip.version == 4 else v6
        if str(ip) in dest or str(ip) in refused:
            continue
        active = bool(set(target.tools) & ACTIVE_TOOLS)
        if (
            active
            and cooldown is not None
            and not cooldown.claim(_cooldown_key(str(ip)), cooldown_seconds)
        ):
            refused.append(str(ip))
            continue
        dest.append(str(ip))
    return Grant(
        job_id=manifest.job_id,
        ips_v4=tuple(sorted(v4)),
        ips_v6=tuple(sorted(v6)),
        timeout_seconds=timeout,
        cooldown_refused=tuple(refused),
    )


def nft_revoke_batches(manifest: Manifest) -> list[str]:
    """Um lote por IP: ``delete`` de um elemento ausente falha, e um IP já expirado não
    pode impedir a remoção dos outros."""
    batches: list[str] = []
    for ip in sorted({str(parse_ip(t.ip)) for t in manifest.targets}):
        set_name = "allowed_v6" if ":" in ip else "allowed_v4"
        batches.append(f"delete element {TABLE} {set_name} {{ {ip} }}\n")
    return batches


def nft_batch(grant: Grant) -> str:
    """Lote nftables. Os IP vêm de ``ipaddress`` (forma canónica), nunca de texto livre."""
    lines: list[str] = []
    for set_name, ips in (("allowed_v4", grant.ips_v4), ("allowed_v6", grant.ips_v6)):
        if ips:
            elements = ", ".join(f"{ip} timeout {grant.timeout_seconds}s" for ip in ips)
            lines.append(f"add element {TABLE} {set_name} {{ {elements} }}")
    return "\n".join(lines) + "\n"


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
    grant = grant_for(manifest, now, cooldown=cooldown or nonces, allow_lab=allow_lab)
    if grant.ips_v4 or grant.ips_v6:
        apply(nft_batch(grant))
    return grant


def revoke_plan(
    token: str,
    keyring: Keyring,
    *,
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
    for batch in nft_revoke_batches(manifest):
        try:
            apply(batch)
        except EgressError:
            continue  # elemento já expirado
    return manifest
