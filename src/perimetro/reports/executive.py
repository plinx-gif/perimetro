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
from perimetro.reports.compliance import summarize
from perimetro.reports.pdf import (
    A4_PORTRAIT,
    TIER_NAMES,
    TIERS,
    Canvas,
    Cover,
    Item,
    Rect,
    Rule,
    Text,
    decimal_pt,
    fit,
    fit_width,
    long_date,
    short_date,
    text_width,
    wrap,
    write_pdf,
)

TOP_ACTIONS = 10
SCANS_SHOWN = 8
HOSTS_PER_ACTION = 4
MAX_OPEN_ROWS = 5_000
_OPEN = ("aberto", "reaberto")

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
    # Prazos de terceiros (ADR 0047).
    "software-fim-de-vida": "Atualizar o software em fim de vida para uma versão com "
    "suporte: deixou de receber correções de segurança",
    "dominio-a-expirar": "Renovar o registo do domínio e ativar a renovação automática",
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
    # Ameaças externas (ADR 0040).
    "dns-parecido-com-email": "Bloquear no email os domínios parecidos com o da empresa e "
    "avisar a equipa",
    "dns-parecido-registado": "Confirmar de quem são os domínios parecidos e vigiá-los",
    "fuga-credenciais": "Mudar as palavras-passe das contas que apareceram em fugas e "
    "ativar MFA em todas",
}

_OPEN_QUERY = """
SELECT f.tier, f.score, f.cve, f.rule, f.kev_version,
       coalesce(a.hostname, f.hostname, dm.name) AS hostname, s.port,
       coalesce(s.product, '') AS product,
       perimetro.finding_opened_at(f.org_id, f.id, f.first_seen)
           + perimetro.tier_deadline(f.tier) < now() AS overdue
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
    overdue: bool = False  # passou o prazo da prioridade (ADR 0039)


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
        overdue=bool(r["overdue"]),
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
        return f"{what} ({f.cve})"
    rule = clean_text(f.rule or "", 80)
    if rule.startswith("segredo-"):  # jsscan (ADR 0035): um tipo por fornecedor
        return (
            "Revogar a chave exposta no código público do site, criar uma nova e usá-la "
            "só no servidor"
        )
    if rule.startswith("servico-exposto-"):  # ADR 0049
        return (
            "Fechar à Internet o serviço interno exposto (firewall e bind à rede interna) "
            "e dar acesso só por VPN"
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


_COL_TIER = 26.0
_COL_TEXT = 66.0
_COL_SCORE = 44.0


def _actions_header(page: Canvas) -> None:
    y = page.y - 9
    page.add(Text("F2", 7, page.margin, y, "N.º", color="meta"))
    page.add(Text("F2", 7, page.margin + _COL_TIER, y, "Prio.", color="meta"))
    page.add(Text("F2", 7, page.margin + _COL_TEXT, y, "Ação", color="meta"))
    page.right_text(page.right - _COL_SCORE, y, "Ativos", "F2", 7, "meta")
    page.right_text(page.right, y, "Pontuação", "F2", 7, "meta")
    page.y = y - 5
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.8, "tinta"))


def _action(page: Canvas, number: int, act: Action) -> None:
    """Uma ação, como linha de tabela: número, prioridade, frase, onde e, à direita,
    quantos ativos resolve e a pontuação. Nunca se parte entre páginas."""
    col_text = page.margin + _COL_TEXT
    width = page.right - col_text - 90
    title = wrap(act.text, "F2", 10, width)
    shown = ", ".join(act.hosts[:HOSTS_PER_ACTION])
    more = len(act.hosts) - HOSTS_PER_ACTION
    where = wrap(f"Onde: {shown}{f' e mais {more}' if more > 0 else ''}", "F3", 7.5, width)
    height = 13.5 * len(title) + 11 * len(where) + (11 if act.kev else 0) + 14
    if page.space(height):
        _actions_header(page)
    base = page.y - 17
    page.add(Text("F4", 12, page.margin, base, str(number), color="tinta"))
    page.tier_marker(page.margin + _COL_TIER, base, act.tier, 8.5)
    y = base
    for line in title:
        page.add(Text("F2", 10, col_text, y, line, color="tinta"))
        y -= 13.5
    page.right_text(page.right - _COL_SCORE, base, str(len(act.hosts)), "F1", 9.5, "tinta")
    page.right_text(page.right, base, decimal_pt(act.score), "F1", 9.5, "tinta")
    for line in where:
        page.add(Text("F3", 7.5, col_text, y, line, color="meta"))
        y -= 11
    if act.kev:
        page.add(Text("F2", 7.5, col_text, y, "Exploração confirmada (lista KEV)", color="P1"))
        y -= 11
    page.y = y + 1
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.4, "linha-clara"))


_PLOT = 96.0  # altura do gráfico de evolução, em pontos


def _evolution(page: Canvas, scans: Sequence[ScanSummary]) -> None:
    """Colunas divergentes por scan, do mais antigo para o mais recente: o que entrou
    (novos e reabertos) acima do eixo, o que foi corrigido abaixo. Mesma escala nos
    dois lados; cada coluna tem o valor escrito, por isso a cor nunca está sozinha."""
    ordered = list(reversed(scans))
    up = max(s.new + s.reopened for s in ordered)
    down = max(s.fixed for s in ordered)
    page.space(_PLOT + 70)
    legend = (("grafite", "Novos"), ("suave", "Reabertos"), ("marca", "Corrigidos"))
    x = page.margin
    for color, label in legend:
        page.add(Rect(x, page.y - 8.5, 7, 7, color))
        page.add(Text("F1", 7.5, x + 11, page.y - 8, label, color="meta"))
        x += 11 + text_width(label, "F1", 7.5) + 16
    page.gap(22)
    unit = _PLOT / max(up + down, 1)
    zero = page.y - 10 - up * unit
    slot = page.inner / len(ordered)
    bar = min(22.0, slot * 0.42)
    for i, s in enumerate(ordered):
        cx = page.margin + slot * i + slot / 2
        left = cx - bar / 2
        y = zero
        for value, color in ((s.new, "grafite"), (s.reopened, "suave")):
            if value:
                h = value * unit
                page.add(Rect(left, y, bar, h - 1, color))
                y += h
        total_up = s.new + s.reopened
        label = str(total_up) if not s.reopened else f"{s.new} + {s.reopened}"
        lx = cx - text_width(label, "F1", 7.5) / 2
        page.add(Text("F1", 7.5, lx, y + 3, label, color="texto"))
        if s.fixed:
            h = s.fixed * unit
            page.add(Rect(left, zero - h, bar, h - 1, "marca"))
        fixed = str(s.fixed)
        fx = cx - text_width(fixed, "F1", 7.5) / 2
        page.add(Text("F1", 7.5, fx, zero - s.fixed * unit - 10, fixed, color="texto"))
        when = short_date(s.finished_at)
        base = zero - down * unit - 24
        page.add(Text("F2", 7.5, cx - text_width(when, "F2", 7.5) / 2, base, when, color="tinta"))
        name = fit_width(s.domain, "F3", 6.5, slot - 6)
        nx = cx - text_width(name, "F3", 6.5) / 2
        page.add(Text("F3", 6.5, nx, base - 10, name, color="meta"))
    page.add(Rule(page.margin, zero - 0.5, page.right, zero - 0.5, 0.6, "tinta"))
    page.y = zero - down * unit - 46


CONTROLS_SHOWN = 10


def _controls(page: Canvas, findings: Sequence[OpenFinding]) -> None:
    """Controlos da ISO 27001:2022 e medidas do NIS2 postos em causa (ADR 0037), do mais
    urgente para o menos urgente. Uma linha por controlo: prioridade mais alta, número,
    nome e quantos problemas em aberto lhe tocam."""
    found = summarize([(f.cve, f.rule, f.kev, f.tier) for f in findings])
    if not found:
        page.paragraph("Nenhum controlo posto em causa pelos problemas em aberto.")
        return
    col_ref = page.margin + 44
    col_text = page.margin + 132
    width = page.right - col_text - 60
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.4, "linha-clara"))
    for s in found[:CONTROLS_SHOWN]:
        lines = wrap(s.title, "F1", 8.5, width)
        page.space(12 * len(lines) + 12)
        top = page.y - 11
        page.tier_marker(page.margin, top, s.worst_tier, 8)
        ref = "ISO" if s.framework == "ISO 27001" else "NIS2"
        page.add(Text("F2", 8.5, col_ref, top, f"{ref} {s.control}", color="tinta"))
        y = top
        for line in lines:
            page.add(Text("F1", 8.5, col_text, y, line, color="texto"))
            y -= 12
        n = f"{s.open_findings} problema{'s' if s.open_findings != 1 else ''}"
        page.add(Text("F1", 7.5, page.right - text_width(n, "F1", 7.5), top, n, color="meta"))
        page.y = y + 5
        page.add(Rule(page.margin, page.y, page.right, page.y, 0.4, "linha-clara"))
    if len(found) > CONTROLS_SHOWN:
        page.gap(4)
        page.paragraph(
            f"E mais {len(found) - CONTROLS_SHOWN} controlos. A lista completa está na API "
            "(/compliance) e nas colunas iso27001 e nis2 do CSV.",
            size=8.5,
            color="meta",
        )
    page.gap(4)
    page.paragraph(
        "NIS2: medidas do artigo 21.º, n.º 2, da Diretiva (UE) 2022/2555, transposta pelo "
        "Decreto-Lei n.º 125/2025. Indica o que cada problema põe em causa; não é uma "
        "declaração de conformidade, que exige uma auditoria ao sistema de gestão.",
        size=8.5,
        color="meta",
    )


def _glossary(page: Canvas) -> None:
    meaning = {
        "P1": "Tratar já, no máximo esta semana.",
        "P2": "Planear para as próximas semanas.",
        "P3": "Melhoria de configuração a agendar.",
        "P4": "Boa prática; corrigir quando houver ocasião.",
    }
    column = page.inner / 4
    page.space(48)
    top = page.y
    for i, tier in enumerate(TIERS):
        x = page.margin + i * column
        end = page.tier_marker(x, top - 9, tier, 8)
        page.add(Text("F2", 8, end + 5, top - 9, TIER_NAMES[tier], color="tinta"))
        for j, line in enumerate(wrap(meaning[tier], "F1", 7.5, column - 14)):
            page.add(Text("F1", 7.5, x, top - 22 - j * 10, line, color="meta"))
    page.y = top - 50


_MAIN = 156.0  # onde começa a coluna principal do sumário


def _summary(page: Canvas, report: Executive, counts: dict[str, int]) -> None:
    """Números na margem; na coluna principal o veredicto, em grande, e o contexto."""
    found = report.open_findings
    kev = sum(1 for f in found if f.kev)
    late = sum(1 for f in found if f.overdue)
    hosts = len({f.hostname for f in found})
    total = sum(counts.values())
    page.section("Sumário executivo")
    top = page.y
    end = page.figures(
        [
            (
                str(total),
                "problemas em aberto" if total != 1 else "problema em aberto",
                f"em {hosts} de {report.assets} ativos analisados",
            ),
            (str(late), "fora do prazo", "P1 3 dias, P2 7, P3 30, P4 90"),
            (str(kev), "com exploração confirmada", "lista KEV da CISA"),
            (str(report.fixed_30d), "corrigidos", "nos últimos 30 dias"),
        ],
        132,
    )
    page.y = top - 4
    page.paragraph(verdict(counts), font="F4", size=17, color="tinta", indent=_MAIN, leading=23)
    page.gap(10)
    if kev:
        noun = "problema está" if kev == 1 else "problemas estão"
        page.paragraph(
            f"{kev} {noun} na lista KEV da CISA: há exploração confirmada na internet.",
            indent=_MAIN,
        )
    if late:
        noun = "problema passou" if late == 1 else "problemas passaram"
        page.paragraph(
            f"{late} {noun} o prazo da prioridade (P1 3 dias, P2 7, P3 30, P4 90).",
            indent=_MAIN,
            width=page.inner - _MAIN,
        )
    page.paragraph(
        f"Nos últimos 30 dias foram corrigidos {report.fixed_30d} problemas.", indent=_MAIN
    )
    if report.truncated:
        page.paragraph(
            f"Nota: contam-se só os primeiros {len(found)} problemas em aberto.",
            color="meta",
            indent=_MAIN,
        )
    page.gap(16)
    page.priority_bar(counts, page.margin + _MAIN, page.inner - _MAIN)
    page.y = min(page.y, end)


def _layout(report: Executive) -> list[list[Item]]:
    page = Canvas(A4_PORTRAIT, "Relatório executivo", report.organization, margin=50)
    counts = {t: 0 for t in TIERS}
    for f in report.open_findings:
        counts[f.tier] = counts.get(f.tier, 0) + 1
    _summary(page, report, counts)

    page.section(
        "Evolução nos últimos scans",
        "Acima do eixo o que entrou em cada scan, abaixo o que ficou corrigido.",
    )
    if not report.scans:
        page.paragraph("Ainda não há scans terminados.")
    else:
        _evolution(page, report.scans)

    actions = top_actions(report.open_findings)
    page.section(
        "O que corrigir primeiro",
        "Cada linha é uma correção e pode resolver vários problemas. A ordem é a da "
        "prioridade e, dentro dela, a da pontuação.",
        new_page=bool(actions),
    )
    if not actions:
        page.paragraph("Nada a fazer neste momento.")
    else:
        _actions_header(page)
    for number, act in enumerate(actions, start=1):
        _action(page, number, act)

    page.section(
        "ISO 27001 e NIS2",
        "Controlos postos em causa pelos problemas em aberto, do mais urgente para o menos.",
        new_page=bool(actions),
    )
    _controls(page, report.open_findings)

    page.section("Como ler este relatório")
    _glossary(page)
    page.paragraph(
        "A prioridade segue a lista KEV da CISA, depois a probabilidade de exploração "
        "(EPSS), depois a gravidade (CVSS). O detalhe técnico de cada problema está no "
        "relatório técnico e no painel.",
        size=8.5,
        color="meta",
    )
    return page.finish(
        Cover(
            "Relatório executivo",
            "Exposição externa e prioridades de correção",
            (
                ("Organização", fit(report.organization, 60)),
                ("Gerado a", long_date(report.generated_at)),
                ("Âmbito", f"{report.assets} ativos com autorização verificada"),
                ("Destina-se a", "Direção e responsáveis pelo serviço"),
            ),
        )
    )


def render_executive(report: Executive) -> bytes:
    return write_pdf(_layout(report), "Perímetro: relatório executivo", A4_PORTRAIT)
