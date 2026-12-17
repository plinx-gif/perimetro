"""Construção de comandos para as ferramentas de scan.

Os argumentos são fixos por ferramenta e por perfil; só os alvos variam, e cada alvo
tem de estar autorizado pelo plano assinado para aquela ferramenta. Não existe forma de
passar flags arbitrárias: um ``Command`` só é criado pelas funções deste módulo.

Escolhas de segurança (ver especificação):

* naabu em connect scan (``-s c``) e Nmap em ``-sT``: nenhum contentor precisa de NET_RAW.
* nuclei sem interactsh, sem atualização automática de templates e sem os protocolos
  ``code``, ``headless``, ``javascript`` e ``file``; exclui ``dos``, ``fuzz``,
  ``intrusive`` e ``bruteforce``.
* httpx sem seguir redirects; o IP fixado é usado e o hostname vai só no cabeçalho Host.
"""

from __future__ import annotations

from dataclasses import dataclass

from perimetro.core.errors import InvalidTargetError
from perimetro.core.manifest import Manifest, Tool
from perimetro.core.netpolicy import parse_ip

# Ritmo, portas, tags e versão dos templates vêm de ``manifest.parameters`` (assinados e
# com tetos validados). Aqui só ficam as exclusões, que nenhum plano pode desligar.
NUCLEI_TEMPLATES_ROOT = "/opt/perimetro/nuclei-templates"
NUCLEI_EXCLUDED_TAGS = "dos,fuzz,intrusive,bruteforce,osint"
NUCLEI_EXCLUDED_PROTOCOLS = "code,headless,javascript,file"


@dataclass(frozen=True, slots=True)
class Command:
    tool: Tool
    argv: tuple[str, ...]
    timeout_seconds: int
    max_output_bytes: int


def _require(manifest: Manifest, hostname: str, ip: str, tool: Tool) -> None:
    canonical_ip = str(parse_ip(ip))
    if canonical_ip != ip or not manifest.allows(hostname, ip, tool):
        raise InvalidTargetError(f"{tool} não autorizado para {hostname} ({ip}) neste plano")
    if hostname.startswith("-") or ip.startswith("-"):
        raise InvalidTargetError("alvo começa por '-'")


def subfinder(manifest: Manifest) -> Command:
    # Recolha passiva: só o domínio do âmbito, que o plano já validou.
    if not any(Tool.SUBFINDER in t.tools for t in manifest.targets):
        raise InvalidTargetError("subfinder não autorizado neste plano")
    return Command(
        Tool.SUBFINDER,
        ("subfinder", "-d", manifest.scope, "-silent", "-oJ", "-duc", "-timeout", "30"),
        timeout_seconds=600,
        max_output_bytes=20 * 1024 * 1024,
    )


def nmap_service_scan(manifest: Manifest, hostname: str, ip: str) -> Command:
    _require(manifest, hostname, ip, Tool.NMAP)
    flag = "-6" if ":" in ip else "-4"
    return Command(
        Tool.NMAP,
        (
            "nmap",
            flag,
            "-sT",
            "-sV",
            "-Pn",
            "-n",
            "--top-ports",
            str(manifest.parameters.top_ports),
            "--max-rate",
            str(manifest.parameters.rate_pps),
            "--host-timeout",
            "15m",
            "--version-intensity",
            "5",
            "-oX",
            "-",
            ip,
        ),
        timeout_seconds=20 * 60,
        max_output_bytes=10 * 1024 * 1024,
    )


def naabu_ports(manifest: Manifest, hostname: str, ip: str) -> Command:
    _require(manifest, hostname, ip, Tool.NAABU)
    return Command(
        Tool.NAABU,
        (
            "naabu",
            "-host",
            ip,
            "-s",
            "c",
            "-top-ports",
            str(manifest.parameters.top_ports),
            "-rate",
            str(manifest.parameters.rate_pps),
            "-json",
            "-silent",
            "-duc",
        ),
        timeout_seconds=15 * 60,
        max_output_bytes=5 * 1024 * 1024,
    )


def httpx_probe(manifest: Manifest, hostname: str, ip: str, port: int = 443) -> Command:
    _require(manifest, hostname, ip, Tool.HTTPX)
    if not 1 <= port <= 65535:
        raise InvalidTargetError("porta inválida")
    host_ip = f"[{ip}]" if ":" in ip else ip
    return Command(
        Tool.HTTPX,
        (
            "httpx",
            "-u",
            f"{host_ip}:{port}",
            "-H",
            f"Host: {hostname}",
            "-sni",
            hostname,
            "-json",
            "-silent",
            "-no-color",
            "-tls-grab",
            "-irh",  # cabeçalhos de resposta no JSON (HSTS, CSP); o parser só guarda esses
            "-title",
            "-tech-detect",
            "-status-code",
            "-cdn",  # CDN/WAF pelo IP (cdncheck, listas embutidas, sem rede) (ADR 0036)
            "-hash",
            "mmh3",  # impressão do corpo: o mesmo site atrás do CDN e na origem
            "-rate-limit",
            "10",
            "-timeout",
            "10",
            "-duc",
        ),
        timeout_seconds=120,
        max_output_bytes=5 * 1024 * 1024,
    )


def nuclei_scan(manifest: Manifest, hostname: str, ip: str, port: int = 443) -> Command:
    _require(manifest, hostname, ip, Tool.NUCLEI)
    if not 1 <= port <= 65535:
        raise InvalidTargetError("porta inválida")
    scheme = "https" if port in (443, 8443) else "http"
    host_ip = f"[{ip}]" if ":" in ip else ip
    return Command(
        Tool.NUCLEI,
        (
            "nuclei",
            # Liga ao IP revalidado pelo worker, com Host e SNI do nome: o nuclei não faz
            # DNS, por isso não há janela de rebinding entre a revalidação e o scan (o
            # nftables continua a recusar qualquer IP fora do plano, ADR 0006).
            "-u",
            f"{scheme}://{host_ip}:{port}",
            "-H",
            f"Host: {hostname}",
            "-sni",
            hostname,
            # Templates de uma versão fixa, validada no laboratório antes de ser promovida.
            "-t",
            f"{NUCLEI_TEMPLATES_ROOT}/{manifest.parameters.nuclei_templates_version}",
            "-tags",
            ",".join(manifest.parameters.nuclei_tags),
            "-etags",
            NUCLEI_EXCLUDED_TAGS,
            "-ept",
            NUCLEI_EXCLUDED_PROTOCOLS,
            "-no-interactsh",
            "-disable-update-check",
            # Um alvo por execução: o "max-host-error" (30 erros) só servia para deixar de
            # testar o alvo a meio, sem aviso, e devolver menos achados (falso negativo
            # silencioso, observado no laboratório). O tempo total continua limitado pelo
            # timeout do passo e o ritmo pelo rate-limit.
            "-no-mhe",
            "-retries",
            "2",
            "-rate-limit",
            str(manifest.parameters.rate_pps),
            "-jsonl",
            # Minimização de dados: sem pedido/resposta em bruto nem comando curl no
            # resultado (podem conter segredos do cliente); ficam os dados extraídos.
            "-omit-raw",
            "-silent",
            "-no-color",
        ),
        timeout_seconds=30 * 60,
        max_output_bytes=20 * 1024 * 1024,
    )


def jsscan_probe(manifest: Manifest, hostname: str, ip: str) -> Command:
    """Segredos e source maps no código do próprio site (ADR 0035). O executável é um
    lançador fixo para ``python -I -m perimetro.scanners.jsscan``."""
    _require(manifest, hostname, ip, Tool.JSSCAN)
    return Command(
        Tool.JSSCAN,
        ("jsscan", "--host", hostname, "--ip", ip),
        timeout_seconds=5 * 60,
        max_output_bytes=1024 * 1024,
    )
