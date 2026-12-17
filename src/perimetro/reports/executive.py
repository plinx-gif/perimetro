"""Relatório executivo em PDF: o estado atual, a evolução e as 10 ações principais.

Para quem decide e não lê tabelas de 500 linhas. Usa o mesmo escritor de PDF e a
mesma identidade visual do relatório técnico (ADR 0012 e 0022): sem rede, sem
ficheiros, sem conteúdo ativo, e cada valor do tenant passa pela mesma limpeza e pelo
mesmo escape.

Os dados vêm da transação RLS da organização, como no relatório técnico.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from perimetro.core.sanitize import clean_text
from perimetro.db.session import Conn
from perimetro.reports.pdf import (
    A4_PORTRAIT,
    CONFIDENTIAL_NOTE,
    Canvas,
    Item,
    Rect,
    Rule,
    Text,
    fit,
    wrap,
    write_pdf,
)

TOP_ACTIONS = 10
SCANS_SHOWN = 8
HOSTS_PER_ACTION = 4
MAX_OPEN_ROWS = 5_000
_OPEN = ("aberto", "reaberto")
TIERS = ("P1", "P2", "P3", "P4")

# O que fazer, em linguagem de quem gere: uma frase por regra conhecida.
RULE_ACTIONS = {
    "git-config": "Bloquear o acesso a /.git no servidor web e tirar o repositório da pasta "
    "pública",
    "tls-certificado-expirado": "Renovar o certificado TLS, que já expirou",
    "tls-certificado-a-expirar": "Renovar o certificado TLS antes de expirar e ativar a "
    "renovação automática",
    "tls-certificado-autoassinado": "Trocar o certificado autoassinado por um de uma CA "
    "pública (por exemplo, Let's Encrypt)",
    "tls-nome-nao-coincide": "Emitir um certificado que inclua este nome",
    "tls-versao-antiga": "Desativar SSL 3.0, TLS 1.0 e TLS 1.1 e manter só TLS 1.2 e 1.3",
    "http-hsts-em-falta": "Ativar HSTS (Strict-Transport-Security com max-age de pelo "
    "menos 180 dias)",
    "http-csp-em-falta": "Definir uma Content-Security-Policy no site",
    # Equipamento de borda com entradas no KEV (ADR 0033).
    "produto_borda_kev": "Confirmar a versão do equipamento de borda e aplicar as correções "
    "do fabricante: tem vulnerabilidades exploradas ativamente",
    # DNS e email (ADR 0034).
    "dns-subdominio-takeover": "Apagar o CNAME pendente ou recriar o recurso na conta da "
    "empresa: o subdomínio pode ser tomado por terceiros",
    "dns-cname-dominio-livre": "Apagar o CNAME que aponta para um domínio por registar",
    "dns-cname-pendente": "Apagar CNAME que apontam para nomes que já não existem",
    "dns-dmarc-em-falta": "Publicar DMARC (p=quarantine, depois p=reject) para travar emails "
    "falsos com o domínio da empresa",
    "dns-dmarc-sem-protecao": "Passar o DMARC de p=none para p=quarantine e depois p=reject",
    "dns-dmarc-parcial": "Aplicar o DMARC a todos os emails (pct=100)",
    "dns-dmarc-sem-relatorios": "Pedir relatórios DMARC (rua) para ver quem envia email pelo "
    "domínio",
    "dns-spf-em-falta": "Publicar SPF com os servidores que enviam email pelo domínio",
    "dns-spf-varios-registos": "Juntar os registos SPF num só",
    "dns-spf-permissivo": "Terminar o SPF em -all em vez de +all ou ?all",
    "dns-spf-sem-all": "Acrescentar -all no fim do SPF",
    "dns-spf-demasiadas-consultas": "Reduzir o SPF a 10 consultas DNS ou menos",
    "dns-dkim-nao-encontrado": "Confirmar que o DKIM está ativo no fornecedor de email",
    "dns-mta-sts-em-falta": "Publicar MTA-STS e TLS-RPT para obrigar a entrega de email com TLS",
    "dns-dnssec-inativo": "Ativar o DNSSEC no fornecedor de DNS",
    "dns-caa-em-falta": "Publicar CAA com as autoridades de certificação usadas",
    # Código público do site (ADR 0035) e proteção à frente do site (ADR 0036).
    "source-map-exposto": "Deixar de publicar os source maps (.map) em produção",
    "origem-exposta": "Fechar a origem do site a tudo o que não seja o CDN/WAF e mudar o IP "
    "se já foi público",
}

_OPEN_QUERY = """
SELECT f.tier, f.score, f.cve, f.rule, f.kev_version,
       coalesce(a.hostname, f.hostname, dm.name) AS hostname, s.port,
       coalesce(s.product, '') AS product
FROM perimetro.findings f
LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
LEFT JOIN perimetro.domains dm ON dm.org_id = f.org_id AND dm.id = f.domain_id
WHERE f.status IN ('aberto', 'reaberto')
ORDER BY f.tier, f.score DESC, 6, s.port NULLS FIRST, f.id
LIMIT %s
"""

_SCANS_QUERY = """
SELECT j.finished_at, d.name,
       count(e.id) FILTER (WHERE e.kind = 'novo') AS novos,
       count(e.id) FILTER (WHERE e.kind = 'reaberto') AS reabertos,
       count(e.id) FILTER (WHERE e.kind = 'corrigido') AS corrigidos
FROM perimetro.scan_jobs j
JOIN perimetro.domains d ON d.org_id = j.org_id AND d.id = j.domain_id
LEFT JOIN perimetro.finding_events e ON e.org_id = j.org_id AND e.job_id = j.id
WHERE j.status = 'done' AND j.finished_at IS NOT NULL
GROUP BY j.id, j.finished_at, d.name
ORDER BY j.finished_at DESC, j.id
LIMIT %s
"""

_COUNTS_QUERY = """
SELECT (SELECT count(*) FROM perimetro.assets) AS ativos,
       (SELECT count(*) FROM perimetro.finding_events
        WHERE kind = 'corrigido' AND at > now() - interval '30 days') AS corrigidos_30d
"""


@dataclass(frozen=True, slots=True)
class OpenFinding:
    tier: str
    score: Decimal
    cve: str | None
    rule: str | None
    kev: bool
    hostname: str
    port: int | None  # None: achado do domínio (DNS e email)
    product: str


@dataclass(frozen=True, slots=True)
class ScanSummary:
    finished_at: datetime
    domain: str
    new: int
    reopened: int
    fixed: int


@dataclass(frozen=True, slots=True)
class Executive:
    organization: str
    generated_at: datetime
    open_findings: tuple[OpenFinding, ...]
    scans: tuple[ScanSummary, ...]
    assets: int
    fixed_30d: int
    truncated: bool = False


@dataclass(slots=True)
class Action:
    tier: str
    score: Decimal
    kev: bool
    text: str
    hosts: list[str] = field(default_factory=list)
    findings: int = 0


def _int(value: Any) -> int:
    return int(str(value))


def _open(r: dict[str, Any]) -> OpenFinding:
    return OpenFinding(
        tier=str(r["tier"]),
        score=Decimal(r["score"]),
        cve=r["cve"],
        rule=r["rule"],
        kev=r["kev_version"] is not None,
        hostname=str(r["hostname"]),
        port=None if r["port"] is None else _int(r["port"]),
        product=str(r["product"] or ""),
    )


def _scan(r: dict[str, Any]) -> ScanSummary:
    return ScanSummary(
        finished_at=r["finished_at"],
        domain=str(r["name"]),
        new=_int(r["novos"]),
        reopened=_int(r["reabertos"]),
        fixed=_int(r["corrigidos"]),
    )


def load_executive(conn: Conn) -> Executive:
    org = conn.execute(
        "SELECT name, now() AS at FROM perimetro.organizations WHERE id = perimetro.current_org()"
    ).fetchone()
    if org is None:
        raise LookupError("organização não encontrada no contexto RLS")
    rows = conn.execute(_OPEN_QUERY, (MAX_OPEN_ROWS + 1,)).fetchall()
    scans = conn.execute(_SCANS_QUERY, (SCANS_SHOWN,)).fetchall()
    counts = conn.execute(_COUNTS_QUERY).fetchone()
    generated = org["at"] if isinstance(org["at"], datetime) else datetime.now(UTC)
    return Executive(
        organization=str(org["name"]),
        generated_at=generated,
        open_findings=tuple(_open(r) for r in rows[:MAX_OPEN_ROWS]),
        scans=tuple(_scan(r) for r in scans),
        assets=_int(counts["ativos"]) if counts else 0,
        fixed_30d=_int(counts["corrigidos_30d"]) if counts else 0,
        truncated=len(rows) > MAX_OPEN_ROWS,
    )


# --- Ações --------------------------------------------------------------------------


def action_text(f: OpenFinding) -> str:
    if f.cve:
        product = clean_text(f.product, 60)
        what = (
            f"Atualizar {product} para uma versão corrigida"
            if product
            else ("Aplicar a correção do fornecedor")
        )
        text = f"{what} ({f.cve})"
        return text + ": exploração confirmada (lista KEV da CISA)" if f.kev else text
    rule = clean_text(f.rule or "", 80)
    if rule.startswith("segredo-"):  # jsscan (ADR 0035): um tipo por fornecedor
        return (
            "Revogar a chave exposta no código público do site, criar uma nova e usá-la "
            "só no servidor"
        )
    return RULE_ACTIONS.get(rule, f"Rever e corrigir: {rule or 'achado sem regra'}")


def top_actions(findings: Sequence[OpenFinding], limit: int = TOP_ACTIONS) -> list[Action]:
    """Agrupa os achados em aberto pela mesma correção (CVE ou regra) e ordena pela
    prioridade mais alta do grupo, depois pela pontuação, depois por quantos ativos
    resolve. A entrada já vem ordenada por prioridade e pontuação."""
    groups: dict[str, Action] = {}
    for f in findings:
        key = f"cve:{f.cve}" if f.cve else f"regra:{f.rule}"
        act = groups.get(key)
        if act is None:
            act = groups[key] = Action(f.tier, f.score, f.kev, action_text(f))
        act.findings += 1
        host = f.hostname if f.port is None else f"{f.hostname}:{f.port}"
        if host not in act.hosts:
            act.hosts.append(host)
        if (f.tier, -f.score) < (act.tier, -act.score):
            act.tier, act.score = f.tier, f.score
        act.kev = act.kev or f.kev
    ordered = sorted(groups.values(), key=lambda a: (a.tier, -a.score, -len(a.hosts), a.text))
    return ordered[:limit]


def verdict(counts: dict[str, int]) -> str:
    if counts["P1"]:
        return "Há problemas P1: devem ser tratados já, esta semana no máximo."
    if counts["P2"]:
        return "Sem P1. Há problemas P2 a planear para as próximas semanas."
    if counts["P3"] or counts["P4"]:
        return "Sem problemas urgentes. Restam melhorias de configuração (P3 e P4)."
    return "Sem problemas em aberto nos ativos analisados."


# --- Composição ---------------------------------------------------------------------


def _scan_row(cells: Sequence[str]) -> str:
    widths = (17, 34, 6, 10, 10)
    return "  ".join(fit(c, w).ljust(w) for c, w in zip(cells, widths, strict=True)).rstrip()


def _action(page: Canvas, number: int, act: Action) -> None:
    """Uma ação: barra lateral com a cor da prioridade, frase, onde e etiquetas."""
    indent = 12
    title = wrap(f"{number}. [{act.tier}] {act.text}", "F2", 10, page.inner - indent)
    shown = ", ".join(act.hosts[:HOSTS_PER_ACTION])
    more = len(act.hosts) - HOSTS_PER_ACTION
    where = wrap(
        f"Onde: {shown}{f' e mais {more}' if more > 0 else ''}",
        "F3",
        8,
        page.inner - indent,
    )
    tags = [f"{len(act.hosts)} ativo(s)", f"pontuação {act.score:.1f}"]
    if act.kev:
        tags.insert(0, "exploração confirmada (KEV)")
    height = 14.5 * len(title) + 12 * len(where) + 14
    page.space(height + 10)
    top = page.y
    for line in title:
        page.text(line, font="F2", size=10, color="tinta", indent=indent, leading=14.5)
    for line in where:
        page.text(line, font="F3", size=8, color="meta", indent=indent, leading=12)
    page.text("  ·  ".join(tags), size=7.5, color="P1" if act.kev else "suave", indent=indent)
    page.add(Rect(page.margin, page.y + 2, 2.5, top - page.y - 2, act.tier))
    page.gap(8)


def _layout(report: Executive) -> list[list[Item]]:
    page = Canvas(A4_PORTRAIT, "RELATÓRIO EXECUTIVO", margin=46)
    counts = {t: 0 for t in TIERS}
    for f in report.open_findings:
        counts[f.tier] = counts.get(f.tier, 0) + 1
    kev = sum(1 for f in report.open_findings if f.kev)
    hosts = len({f.hostname for f in report.open_findings})
    total = sum(counts.values())
    generated = report.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    page.title(
        "Relatório executivo",
        f"Organização: {fit(report.organization, 60)}  |  Gerado em {generated}",
    )
    page.kpis(
        [
            ("Em aberto", str(total), "tinta"),
            ("Prioridade P1", str(counts["P1"]), "P1" if counts["P1"] else "tinta"),
            ("Exploração confirmada", str(kev), "P1" if kev else "tinta"),
            ("Corrigidos em 30 dias", str(report.fixed_30d), "tinta"),
        ]
    )

    page.section(1, "Situação atual")
    page.paragraph(verdict(counts), font="F2", size=10.5, color="tinta")
    page.gap(2)
    page.paragraph(
        f"Problemas em aberto: {total} (P1: {counts['P1']} · P2: {counts['P2']} · "
        f"P3: {counts['P3']} · P4: {counts['P4']})"
    )
    page.paragraph(f"Com exploração confirmada (lista KEV da CISA): {kev}")
    page.paragraph(f"Ativos com problemas em aberto: {hosts} de {report.assets} analisados")
    page.paragraph(f"Problemas corrigidos nos últimos 30 dias: {report.fixed_30d}")
    if report.truncated:
        page.paragraph(
            f"Nota: contam-se só os primeiros {len(report.open_findings)} problemas em aberto.",
            color="P2",
        )

    page.section(2, f"As {TOP_ACTIONS} ações principais")
    actions = top_actions(report.open_findings)
    if not actions:
        page.paragraph("Nada a fazer neste momento.")
    for number, act in enumerate(actions, start=1):
        _action(page, number, act)

    page.section(3, "Evolução nos últimos scans")
    if not report.scans:
        page.paragraph("Ainda não há scans terminados.")
    else:
        header = _scan_row(["Terminado", "Domínio", "Novos", "Reabertos", "Corrigidos"])
        page.space(14)
        page.add(Rect(page.margin - 4, page.y - 13, page.inner + 8, 13, "fundo"))
        page.add(Text("F3", 8, page.margin, page.y - 9.5, header, True, "titulo"))
        page.y -= 13
        for s in report.scans:
            when = s.finished_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M")
            row = _scan_row([when, s.domain, str(s.new), str(s.reopened), str(s.fixed)])
            page.space(12)
            page.add(Text("F3", 8, page.margin, page.y - 8, row, True, "tinta"))
            page.y -= 12
            page.add(
                Rule(
                    page.margin - 4,
                    page.y + 1,
                    page.width - page.margin + 4,
                    page.y + 1,
                    0.3,
                    "linha-clara",
                )
            )

    page.section(4, "Como ler este relatório")
    page.paragraph(
        "P1: tratar já. P2: nas próximas semanas. P3 e P4: melhorias planeadas. "
        "A prioridade segue a lista KEV, depois a probabilidade de exploração (EPSS), "
        "depois a gravidade (CVSS). O detalhe técnico está no relatório técnico e no painel.",
        size=8.5,
        color="meta",
    )
    return page.finish(CONFIDENTIAL_NOTE)


def render_executive(report: Executive) -> bytes:
    return write_pdf(_layout(report), "Perímetro: relatório executivo", A4_PORTRAIT)
