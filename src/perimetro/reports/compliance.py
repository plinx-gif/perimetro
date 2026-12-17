"""Cada achado ligado aos controlos da ISO/IEC 27001:2022 (Anexo A) e às medidas do
NIS2 (ADR 0037).

O NIS2 é a Diretiva (UE) 2022/2555, transposta em Portugal pelo Decreto-Lei n.º
125/2025 (regime jurídico da cibersegurança). As medidas de gestão de riscos são as do
artigo 21.º, n.º 2, alíneas a) a j), da diretiva; o texto nacional segue-as.

O mapeamento diz que controlo o achado põe em causa, para o cliente juntar ao seu
sistema de gestão ou ao relatório para o CNCS. Não diz que a empresa está ou não
conforme: isso exige uma auditoria, e um EASM só vê o que está exposto à Internet.

Módulo puro: sem rede, sem BD.
"""

from __future__ import annotations

from dataclasses import dataclass

ISO = {
    "A.5.7": "Informação sobre ameaças",
    "A.5.14": "Transferência de informação",
    "A.5.17": "Informação de autenticação",
    "A.5.23": "Segurança da informação na utilização de serviços cloud",
    "A.5.30": "Preparação das TIC para a continuidade do negócio",
    "A.8.4": "Acesso ao código-fonte",
    "A.8.8": "Gestão de vulnerabilidades técnicas",
    "A.8.9": "Gestão da configuração",
    "A.8.12": "Prevenção de fuga de dados",
    "A.8.20": "Segurança de redes",
    "A.8.21": "Segurança dos serviços de rede",
    "A.8.22": "Segregação de redes",
    "A.8.24": "Utilização de criptografia",
    "A.8.25": "Ciclo de vida de desenvolvimento seguro",
}

NIS2 = {
    "a": "Políticas de análise dos riscos e de segurança dos sistemas de informação",
    "c": "Continuidade das atividades, incluindo cópias de segurança, recuperação de "
    "desastres e gestão de crises",
    "e": "Segurança na aquisição, desenvolvimento e manutenção, incluindo o tratamento "
    "e a divulgação de vulnerabilidades",
    "g": "Práticas básicas de ciber-higiene",
    "h": "Políticas e procedimentos relativos à criptografia e à cifragem",
    "i": "Controlo do acesso e gestão de ativos",
    "j": "Autenticação multifator e comunicações seguras",
}


@dataclass(frozen=True, slots=True)
class Mapping:
    iso: tuple[str, ...]
    nis2: tuple[str, ...]  # alíneas do art. 21.º, n.º 2

    def iso_text(self) -> str:
        return ", ".join(self.iso)

    def nis2_text(self) -> str:
        return ", ".join(f"21.º(2)({x})" for x in self.nis2)


_CVE = Mapping(("A.8.8",), ("e",))
_KEV = Mapping(("A.8.8", "A.5.7"), ("e",))
_BY_RULE: dict[str, Mapping] = {
    # Equipamento de borda com vulnerabilidades exploradas (ADR 0033).
    "produto_borda_kev": Mapping(("A.8.8", "A.5.7", "A.8.20"), ("e", "a")),
    # TLS e cabeçalhos (ADR 0017).
    "tls-versao-antiga": Mapping(("A.8.24", "A.8.21"), ("h",)),
    "tls-certificado-expirado": Mapping(("A.8.24",), ("h",)),
    "tls-certificado-a-expirar": Mapping(("A.8.24", "A.8.9"), ("h",)),
    "tls-certificado-autoassinado": Mapping(("A.8.24",), ("h",)),
    "tls-nome-nao-coincide": Mapping(("A.8.24", "A.8.9"), ("h",)),
    "http-hsts-em-falta": Mapping(("A.8.24", "A.8.9"), ("h", "j")),
    "http-csp-em-falta": Mapping(("A.8.9", "A.8.25"), ("g",)),
    # Ficheiros e painéis expostos (nuclei).
    "git-config": Mapping(("A.8.4", "A.8.12", "A.8.9"), ("e", "i")),
    # Código público do site (ADR 0035).
    "source-map-exposto": Mapping(("A.8.4", "A.8.25"), ("e",)),
    # Prazos de terceiros (ADR 0047).
    "software-fim-de-vida": Mapping(("A.8.8", "A.8.9"), ("e",)),
    "dominio-a-expirar": Mapping(("A.5.30", "A.8.9"), ("c", "g")),
    # Proteção à frente do site (ADR 0036).
    "origem-exposta": Mapping(("A.8.20", "A.8.21", "A.8.9"), ("a", "g")),
}
_BY_PREFIX: tuple[tuple[str, Mapping], ...] = (
    # Serviços que não deviam estar abertos (ADR 0049): segurança e segregação de redes.
    ("servico-exposto-", Mapping(("A.8.20", "A.8.21", "A.8.22"), ("a", "g"))),
    ("segredo-", Mapping(("A.5.17", "A.8.12", "A.8.25"), ("i", "e"))),
    ("dns-spf-", Mapping(("A.5.14", "A.8.21"), ("j", "g"))),
    ("dns-dmarc-", Mapping(("A.5.14", "A.8.21"), ("j", "g"))),
    ("dns-dkim-", Mapping(("A.5.14", "A.8.24"), ("j", "h"))),
    ("dns-mta-sts-", Mapping(("A.5.14", "A.8.24"), ("j", "h"))),
    ("dns-dnssec-", Mapping(("A.8.21", "A.8.24"), ("g", "h"))),
    ("dns-caa-", Mapping(("A.8.24", "A.8.9"), ("h",))),
    ("dns-subdominio-", Mapping(("A.8.9", "A.5.23", "A.8.21"), ("i", "g"))),
    ("dns-cname-", Mapping(("A.8.9", "A.5.23", "A.8.21"), ("i", "g"))),
    # Domínios parecidos (ADR 0040): ameaça externa contra o email e os clientes.
    ("dns-parecido-", Mapping(("A.5.7", "A.5.14"), ("g", "a"))),
    # Contas da empresa em fugas de dados públicas (ADR 0040): a MFA é a mitigação.
    ("fuga-credenciais", Mapping(("A.5.17", "A.5.7"), ("j", "i", "g"))),
    ("tls-", Mapping(("A.8.24",), ("h",))),
    ("http-", Mapping(("A.8.9",), ("g",))),
)
_DEFAULT = Mapping(("A.8.8", "A.8.9"), ("e", "g"))


def mapping(cve: str | None, rule: str | None, kev: bool = False) -> Mapping:
    """Controlos para um achado. Uma CVE é sempre gestão de vulnerabilidades; no KEV,
    também informação sobre ameaças. Regras sem entrada própria caem no genérico."""
    if cve:
        return _KEV if kev else _CVE
    name = rule or ""
    if name in _BY_RULE:
        return _BY_RULE[name]
    for prefix, found in _BY_PREFIX:
        if name.startswith(prefix):
            return found
    return _DEFAULT


@dataclass(frozen=True, slots=True)
class ControlSummary:
    framework: str  # "ISO 27001" | "NIS2"
    control: str
    title: str
    open_findings: int
    worst_tier: str


def summarize(findings: list[tuple[str | None, str | None, bool, str]]) -> list[ControlSummary]:
    """(cve, regra, kev, prioridade) dos achados em aberto -> um resumo por controlo,
    pela ordem: pior prioridade, mais achados, número do controlo."""
    iso: dict[str, list[str]] = {}
    nis: dict[str, list[str]] = {}
    for cve, rule, kev, tier in findings:
        found = mapping(cve, rule, kev)
        for c in found.iso:
            iso.setdefault(c, []).append(tier)
        for x in found.nis2:
            nis.setdefault(x, []).append(tier)
    out = [ControlSummary("ISO 27001", c, ISO[c], len(t), min(t)) for c, t in iso.items()] + [
        ControlSummary("NIS2", f"21.º(2)({x})", NIS2[x], len(t), min(t)) for x, t in nis.items()
    ]
    return sorted(out, key=lambda s: (s.worst_tier, -s.open_findings, s.framework, s.control))
