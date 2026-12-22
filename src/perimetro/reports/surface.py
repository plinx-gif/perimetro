"""Relatório da superfície de ataque em PDF: o que a organização tem à vista na Internet
(ADR 0051).

Responde a "o que está exposto", não a "o que está mal": nomes, endereços, serviços e
versões, com o que apareceu de novo. Os problemas ficam no relatório técnico; aqui só
aparece quantos estão em aberto em cada serviço.

Usa o mesmo escritor de PDF dos outros relatórios (sem rede, sem ficheiros, sem conteúdo
ativo) e lê dentro da transação RLS da organização.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from perimetro.db.session import Conn
from perimetro.reports.pdf import (
    A4_LANDSCAPE,
    ROW_HEIGHT,
    Canvas,
    Column,
    Cover,
    Item,
    Rect,
    Text,
    fit,
    fit_width,
    iso_day,
    long_date,
    write_pdf,
)

MAX_SURFACE_ROWS = 3_000
PORTS_SHOWN = 10
NEW_DAYS = 30

_DOMAINS_QUERY = """
SELECT name, status, verified_at FROM perimetro.domains ORDER BY name LIMIT 500
"""

# Um ativo é um par nome e IP. Sem serviços vistos, fica uma linha com a porta a nulo.
_SURFACE_QUERY = """
SELECT a.hostname, host(a.ip) AS ip, a.first_seen, a.last_seen AS asset_seen,
       s.port, coalesce(s.protocol, '') AS protocol, coalesce(s.service, '') AS service,
       coalesce(s.product, '') AS product, coalesce(s.version, '') AS version,
       s.last_seen AS service_seen,
       coalesce(ac.criticality, 'normal') AS criticality, coalesce(ac.owner, '') AS owner,
       count(f.id) AS open_findings, min(f.tier) AS worst
FROM perimetro.assets a
LEFT JOIN perimetro.services s ON s.org_id = a.org_id AND s.asset_id = a.id
LEFT JOIN perimetro.findings f ON f.org_id = s.org_id AND f.service_id = s.id
       AND f.status IN ('aberto', 'reaberto')
LEFT JOIN perimetro.asset_context ac ON ac.org_id = a.org_id AND ac.hostname = a.hostname
GROUP BY a.id, s.id, ac.criticality, ac.owner
ORDER BY a.hostname, a.ip, s.port NULLS FIRST, s.protocol
LIMIT %s
"""


@dataclass(frozen=True, slots=True)
class SurfaceRow:
    hostname: str
    ip: str
    first_seen: datetime  # do ativo
    last_seen: datetime  # do serviço ou, sem serviços, do ativo
    port: int | None  # None: nome sem serviços à vista
    protocol: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    criticality: str = "normal"
    owner: str = ""
    open_findings: int = 0
    worst: str = ""


@dataclass(frozen=True, slots=True)
class DomainRow:
    name: str
    status: str
    verified_at: datetime | None


@dataclass(frozen=True, slots=True)
class Surface:
    organization: str
    generated_at: datetime
    domains: tuple[DomainRow, ...]
    rows: tuple[SurfaceRow, ...]
    truncated: bool = False


def _row(r: dict[str, Any]) -> SurfaceRow:
    return SurfaceRow(
        hostname=str(r["hostname"]),
        ip=str(r["ip"]),
        first_seen=r["first_seen"],
        last_seen=r["service_seen"] or r["asset_seen"],
        port=None if r["port"] is None else int(r["port"]),
        protocol=str(r["protocol"]),
        service=str(r["service"]),
        product=str(r["product"]),
        version=str(r["version"]),
        criticality=str(r["criticality"]),
        owner=str(r["owner"]),
        open_findings=int(r["open_findings"]),
        worst=str(r["worst"] or ""),
    )


def load_surface(conn: Conn, limit: int = MAX_SURFACE_ROWS) -> Surface:
    org = conn.execute(
        "SELECT name, now() AS at FROM perimetro.organizations WHERE id = perimetro.current_org()"
    ).fetchone()
    if org is None:
        raise LookupError("organização não encontrada no contexto RLS")
    domains = conn.execute(_DOMAINS_QUERY).fetchall()
    rows = conn.execute(_SURFACE_QUERY, (limit + 1,)).fetchall()
    generated = org["at"] if isinstance(org["at"], datetime) else datetime.now(UTC)
    return Surface(
        organization=str(org["name"]),
        generated_at=generated,
        domains=tuple(
            DomainRow(
                name=str(d["name"]),
                status=str(d["status"]),
                verified_at=d["verified_at"] if isinstance(d["verified_at"], datetime) else None,
            )
            for d in domains
        ),
        rows=tuple(_row(r) for r in rows[:limit]),
        truncated=len(rows) > limit,
    )


# --- Composição ---------------------------------------------------------------------

_INVENTORY: tuple[Column, ...] = (
    Column("Nome", "F3", 168),
    Column("IP", "F3", 110),
    Column("Porta", "F3", 58, right=True),
    Column("Serviço", "F1", 76),
    Column("Produto e versão", "F1", 150),
    Column("Dono", "F1", 86),
    Column("Pior", "F2", 34, kind="prioridade"),
    Column("Aberto", "F1", 38, right=True),
    Column("Visto a", "F3", 50, right=True),
)

_NEW: tuple[Column, ...] = (
    Column("Nome", "F3", 330),
    Column("IP", "F3", 200),
    Column("Serviços", "F1", 120, right=True),
    Column("Primeira vez visto a", "F3", 120, right=True),
)

_DOMAINS: tuple[Column, ...] = (
    Column("Domínio", "F3", 330),
    Column("Posse", "F1", 200),
    Column("Verificado a", "F3", 120, right=True),
    Column("Nomes vistos", "F1", 120, right=True),
)

_STATUS = {
    "verified": "verificada por TXT",
    "pending": "por verificar",
    "failed": "verificação falhou",
    "revoked": "revogada",
}


def _ports(page: Canvas, services: Sequence[SurfaceRow], indent: float) -> None:
    """Barras horizontais: quantos serviços há em cada porta, com o valor escrito."""
    counts = Counter((r.port, r.protocol) for r in services)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0] or 0, kv[0][1]))
    x = page.margin + indent
    bar_x = x + 150
    scale = (page.right - bar_x - 30) / max(counts.values())
    page.add(Text("F2", 9, x, page.y - 8, "Serviços por porta", color="tinta"))
    page.gap(20)
    for (port, protocol), n in ranked[:PORTS_SHOWN]:
        names = Counter(r.service for r in services if (r.port, r.protocol) == (port, protocol))
        base = page.y - 9
        page.add(Text("F3", 8, x, base, f"{port}/{protocol}", color="tinta"))
        name = fit_width(names.most_common(1)[0][0], "F1", 8, 76)
        if name:
            page.add(Text("F1", 8, x + 66, base, name, color="meta"))
        page.add(Rect(bar_x, base - 1, n * scale, 8, "grafite"))
        page.add(Text("F2", 8, bar_x + n * scale + 5, base, str(n), color="tinta"))
        page.gap(15)
    rest = len(ranked) - PORTS_SHOWN
    if rest > 0:
        page.gap(4)
        page.text(f"E mais {rest} portas, no inventário.", size=8, color="meta", indent=indent)


def _summary(page: Canvas, report: Surface, services: Sequence[SurfaceRow]) -> None:
    names = {r.hostname for r in report.rows}
    verified = sum(1 for d in report.domains if d.status == "verified")
    page.section(
        "O que está à vista",
        "Nomes, endereços e serviços que qualquer pessoa na Internet consegue alcançar, "
        "segundo os scans feitos.",
    )
    top = page.y
    end = page.figures(
        [
            (
                str(len(names)),
                "nomes",
                f"em {verified} domínio{'s' if verified != 1 else ''} com posse provada",
            ),
            (str(len({r.ip for r in report.rows})), "endereços IP", ""),
            (
                str(len(services)),
                "serviços abertos",
                f"em {len({r.port for r in services})} portas",
            ),
        ],
        150,
    )
    page.y = top - 4
    if services:
        _ports(page, services, 194)
    else:
        page.paragraph("Nenhum serviço à vista nos scans feitos.", indent=194)
    page.y = min(page.y, end)


def _recent(page: Canvas, report: Surface) -> None:
    since = report.generated_at - timedelta(days=NEW_DAYS)
    fresh: dict[tuple[str, str], list[SurfaceRow]] = {}
    for r in report.rows:
        if r.first_seen >= since:
            fresh.setdefault((r.hostname, r.ip), []).append(r)
    page.section(
        f"Novo nos últimos {NEW_DAYS} dias",
        "O que não se via antes. Confirme que cada nome foi publicado de propósito.",
    )
    if not fresh:
        page.paragraph("Nenhum nome novo neste período.")
        return
    page.table_header(_NEW)
    for (name, ip), rows in sorted(fresh.items(), key=lambda kv: kv[1][0].first_seen, reverse=True):
        n = sum(1 for r in rows if r.port is not None)
        page.table_row(_NEW, [name, ip, str(n), iso_day(rows[0].first_seen)])


def _inventory(page: Canvas, rows: Sequence[SurfaceRow]) -> None:
    page.section(
        "Inventário",
        "Um serviço por linha, agrupado por nome. A coluna Aberto conta os problemas em "
        "aberto nesse serviço; o detalhe está no relatório técnico.",
        new_page=True,
    )
    page.table_header(_INVENTORY)
    previous: tuple[str, str] | None = None
    for i, r in enumerate(rows):
        key = (r.hostname, r.ip)
        opened = len(page.pages)
        # No início de uma página o nome repete-se, para a linha se perceber sozinha.
        if page.y - ROW_HEIGHT < page.bottom:
            page.new_page()
            page.table_header(_INVENTORY)
        first = key != previous or len(page.pages) != opened
        last = i + 1 == len(rows) or (rows[i + 1].hostname, rows[i + 1].ip) != key
        page.table_row(
            _INVENTORY,
            [
                r.hostname if first else "",
                r.ip if first else "",
                "" if r.port is None else f"{r.port}/{r.protocol}",
                "sem serviços" if r.port is None else r.service,
                " ".join(p for p in (r.product, r.version) if p),
                (r.owner or "sem dono") if first else "",
                r.worst,
                str(r.open_findings) if r.open_findings else "",
                iso_day(r.last_seen),
            ],
            rule=last,
        )
        previous = key


def _layout(report: Surface) -> list[list[Item]]:
    page = Canvas(A4_LANDSCAPE, "Relatório da superfície de ataque", report.organization)
    services = [r for r in report.rows if r.port is not None]
    _summary(page, report, services)
    _recent(page, report)
    if report.rows:
        _inventory(page, report.rows)
        if report.truncated:
            page.gap(6)
            page.paragraph(
                f"Atenção: o inventário inclui só as primeiras {len(report.rows)} linhas.",
                size=8.5,
                color="meta",
            )
    page.section("Domínios", "Só se analisam nomes de domínios cuja posse foi provada.")
    if report.domains:
        page.table_header(_DOMAINS)
        names = {r.hostname for r in report.rows}
        for d in report.domains:
            seen = sum(1 for n in names if n == d.name or n.endswith("." + d.name))
            page.table_row(
                _DOMAINS,
                [d.name, _STATUS.get(d.status, d.status), iso_day(d.verified_at), str(seen)],
            )
    else:
        page.paragraph("Sem domínios registados.")
    return page.finish(
        Cover(
            "Relatório da superfície de ataque",
            "Nomes, endereços e serviços expostos à Internet",
            (
                ("Organização", fit(report.organization, 80)),
                ("Gerado a", long_date(report.generated_at)),
                ("Âmbito", f"{len(report.domains)} domínios, {len(services)} serviços"),
                ("Destina-se a", "Responsáveis pela infraestrutura"),
            ),
        )
    )


def render_surface(report: Surface) -> bytes:
    return write_pdf(_layout(report), "Perímetro: relatório da superfície de ataque")
