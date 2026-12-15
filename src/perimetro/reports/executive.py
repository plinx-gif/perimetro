"""Relatório executivo em PDF: o estado atual, a evolução e as 10 ações principais.

Para quem decide e não lê tabelas de 500 linhas. Usa o mesmo escritor de PDF só de
texto do relatório técnico (ADR 0012): sem rede, sem ficheiros, sem conteúdo ativo, e
cada valor do tenant passa pela mesma limpeza e pelo mesmo escape.

Os dados vêm da transação RLS da organização, como no relatório técnico.
"""

from __future__ import annotations

import textwrap
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from perimetro.core.sanitize import clean_text
from perimetro.db.session import Conn
from perimetro.reports.pdf import MARGIN, PAGE_HEIGHT, PAGE_WIDTH, Text, fit, write_pdf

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
}

_OPEN_QUERY = """
SELECT f.tier, f.score, f.cve, f.rule, f.kev_version, a.hostname, s.port, s.product
FROM perimetro.findings f
JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
WHERE f.status IN ('aberto', 'reaberto')
ORDER BY f.tier, f.score DESC, a.hostname, s.port, f.id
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
    port: int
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
        port=_int(r["port"]),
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
        host = f"{f.hostname}:{f.port}"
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

_BODY = 9.5
_LINE = 13.0
_WRAP = 150  # caracteres por linha de texto corrido (Helvetica 9,5 pt, A4 horizontal)


class _Pages:
    def __init__(self) -> None:
        self.pages: list[list[Text]] = [[]]
        self.y: float = PAGE_HEIGHT - MARGIN - 14

    def space(self, needed: float) -> None:
        if self.y - needed < MARGIN + 24:
            self.pages.append([])
            self.y = PAGE_HEIGHT - MARGIN - 14

    def line(self, text: str, font: str = "F1", size: float = _BODY, indent: float = 0) -> None:
        self.space(_LINE)
        self.pages[-1].append(Text(font, size, MARGIN + indent, self.y, text))
        self.y -= _LINE if size <= 10 else size + 5

    def pre(self, text: str, bold: bool = False) -> None:
        self.space(_LINE)
        self.pages[-1].append(
            Text("F4" if bold else "F3", 8.5, MARGIN, self.y, text, preformatted=True)
        )
        self.y -= 11.5

    def wrapped(self, text: str, indent: float = 0, font: str = "F1") -> None:
        for part in textwrap.wrap(clean_text(text, 2000), _WRAP) or [""]:
            self.line(part, font=font, indent=indent)

    def gap(self, size: float = 8) -> None:
        self.y -= size


def _scan_row(cells: Sequence[str]) -> str:
    widths = (17, 40, 8, 10, 11)
    return "  ".join(fit(c, w).ljust(w) for c, w in zip(cells, widths, strict=True)).rstrip()


def _layout(report: Executive) -> list[list[Text]]:
    out = _Pages()
    counts = {t: 0 for t in TIERS}
    for f in report.open_findings:
        counts[f.tier] = counts.get(f.tier, 0) + 1
    kev = sum(1 for f in report.open_findings if f.kev)
    hosts = len({f.hostname for f in report.open_findings})
    generated = report.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    out.line("Perímetro · Relatório executivo", font="F2", size=16)
    out.line(f"Organização: {fit(report.organization, 80)}")
    out.line(f"Gerado em {generated}")
    out.gap()

    out.line("Situação atual", font="F2", size=12)
    out.wrapped(verdict(counts), font="F2")
    total = sum(counts.values())
    out.line(
        f"Problemas em aberto: {total} (P1: {counts['P1']} · P2: {counts['P2']} · "
        f"P3: {counts['P3']} · P4: {counts['P4']})"
    )
    out.line(f"Com exploração confirmada (lista KEV da CISA): {kev}")
    out.line(f"Ativos com problemas em aberto: {hosts} de {report.assets} analisados")
    out.line(f"Problemas corrigidos nos últimos 30 dias: {report.fixed_30d}")
    if report.truncated:
        out.line(
            f"Nota: contam-se só os primeiros {len(report.open_findings)} problemas em aberto."
        )
    out.gap()

    out.line(f"As {TOP_ACTIONS} ações principais", font="F2", size=12)
    actions = top_actions(report.open_findings)
    if not actions:
        out.line("Nada a fazer neste momento.")
    for number, act in enumerate(actions, start=1):
        out.space(_LINE * 2)
        out.wrapped(f"{number}. [{act.tier}] {act.text}", font="F2" if act.kev else "F1")
        shown = ", ".join(act.hosts[:HOSTS_PER_ACTION])
        more = len(act.hosts) - HOSTS_PER_ACTION
        extra = f" e mais {more}" if more > 0 else ""
        out.wrapped(f"Onde: {shown}{extra}", indent=14)
    out.gap()

    out.line("Evolução nos últimos scans", font="F2", size=12)
    if not report.scans:
        out.line("Ainda não há scans terminados.")
    else:
        out.pre(_scan_row(["Terminado", "Domínio", "Novos", "Reabertos", "Corrigidos"]), True)
        for s in report.scans:
            when = s.finished_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M")
            out.pre(_scan_row([when, s.domain, str(s.new), str(s.reopened), str(s.fixed)]))
    out.gap()
    out.wrapped(
        "Prioridades: P1 tratar já; P2 nas próximas semanas; P3 e P4 melhorias planeadas. "
        "A prioridade segue a lista KEV, depois a probabilidade de exploração (EPSS), "
        "depois a gravidade (CVSS). O detalhe técnico está no relatório técnico e no painel."
    )

    total_pages = len(out.pages)
    for number, items in enumerate(out.pages, start=1):
        items.append(
            Text(
                "F1",
                7,
                MARGIN,
                MARGIN - 8,
                "Confidencial: descreve a exposição de sistemas a ataques. "
                "Partilhe só com quem precisa.",
            )
        )
        label = f"Página {number} de {total_pages}"
        items.append(Text("F1", 7, PAGE_WIDTH - MARGIN - 60, MARGIN - 8, label))
    return out.pages


def render_executive(report: Executive) -> bytes:
    return write_pdf(_layout(report), "Perímetro: relatório executivo")
