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

from perimetro.core.errors import ManifestError
from perimetro.core.manifest import Keyring, Manifest, NonceStore, verify
from perimetro.core.netpolicy import is_forbidden_ip, parse_ip

TABLE = "inet perimetro_scan"
NFT = "/usr/sbin/nft"
MIN_TIMEOUT_SECONDS = 1


class EgressError(Exception):
    """Plano recusado ou falha ao aplicar as regras."""


@dataclass(frozen=True, slots=True)
class Grant:
    job_id: str
    ips_v4: tuple[str, ...]
    ips_v6: tuple[str, ...]
    timeout_seconds: int


def grant_for(manifest: Manifest, now: datetime | None = None) -> Grant:
    """Calcula a permissão de egress de um plano já verificado."""
    current = int((now or datetime.now(UTC)).timestamp())
    timeout = manifest.expires_at - current
    if timeout < MIN_TIMEOUT_SECONDS:
        raise EgressError("plano expirado")
    v4: list[str] = []
    v6: list[str] = []
    for target in manifest.targets:
        ip = parse_ip(target.ip)
        # Defesa em profundidade: mesmo com assinatura válida, nunca abrir destinos não
        # públicos fora do modo lab. O bloqueio estático do nftables vem antes, de qualquer
        # forma; em modo lab os alvos ficam numa rede Docker interna que não passa por aqui.
        if is_forbidden_ip(ip) and not manifest.lab_mode:
            raise EgressError("plano contém IP proibido")
        (v4 if ip.version == 4 else v6).append(str(ip))
    return Grant(
        job_id=manifest.job_id,
        ips_v4=tuple(sorted(set(v4))),
        ips_v6=tuple(sorted(set(v6))),
        timeout_seconds=timeout,
    )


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


def handle_plan(
    token: str,
    keyring: Keyring,
    nonces: NonceStore,
    *,
    apply: Callable[[str], None] = apply_batch,
    now: datetime | None = None,
) -> Grant:
    """Verifica o plano e abre o egress para os seus IP até ao fim da validade."""
    try:
        manifest = verify(token, keyring, nonces, now=now, consume=False)
    except ManifestError as exc:
        raise EgressError("plano recusado") from exc
    grant = grant_for(manifest, now)
    if not nonces.claim(f"{manifest.nonce}:egress", grant.timeout_seconds + 60):
        raise EgressError("plano já aplicado")
    apply(nft_batch(grant))
    return grant
