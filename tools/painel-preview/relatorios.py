"""Gera os três relatórios PDF com dados FICTÍCIOS, só para rever o design.

Uso: python tools/painel-preview/relatorios.py <pasta> [normal|vazio|grande]
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from perimetro.reports.data import Export, FindingRow
from perimetro.reports.executive import Executive, OpenFinding, ScanSummary, render_executive
from perimetro.reports.pdf import render_pdf
from perimetro.reports.surface import DomainRow, Surface, SurfaceRow, render_surface

NOW = datetime(2026, 12, 22, 9, 30, tzinfo=UTC)
ORG = "Exemplo, Lda."
DAYS = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}

# (prioridade, pontuação, CVE, regra, nome, porta, produto, versão, KEV, EPSS, CVSS, dono)
BASE = [
    (
        "P1",
        "97.5",
        "CVE-2024-3400",
        None,
        "vpn.exemplo.pt",
        443,
        "PAN-OS",
        "10.2.9",
        True,
        "0.943",
        "10.0",
        "Equipa de rede",
    ),
    (
        "P1",
        "93.1",
        "CVE-2023-4966",
        None,
        "acesso.exemplo.pt",
        443,
        "NetScaler ADC",
        "13.1",
        True,
        "0.971",
        "9.4",
        "Equipa de rede",
    ),
    (
        "P1",
        "88.0",
        None,
        "git-config",
        "www.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Loja online",
    ),
    (
        "P2",
        "81.2",
        "CVE-2024-6387",
        None,
        "ssh.exemplo.pt",
        22,
        "OpenSSH",
        "9.2p1",
        False,
        "0.412",
        "8.1",
        "",
    ),
    (
        "P2",
        "74.0",
        "CVE-2023-44487",
        None,
        "loja.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        True,
        "0.944",
        "7.5",
        "Loja online",
    ),
    (
        "P2",
        "70.5",
        None,
        "software-fim-de-vida",
        "mail.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Serviços internos",
    ),
    ("P2", "66.0", None, "dns-dmarc-em-falta", "exemplo.pt", None, "", "", False, None, None, ""),
    (
        "P3",
        "55.0",
        None,
        "servico-exposto-redis",
        "cache.exemplo.pt",
        6379,
        "Redis",
        "6.0",
        False,
        None,
        None,
        "",
    ),
    (
        "P3",
        "48.2",
        "CVE-2023-25690",
        None,
        "portal.exemplo.pt",
        443,
        "Apache httpd",
        "2.4.54",
        False,
        "0.087",
        "9.8",
        "Clientes",
    ),
    (
        "P3",
        "40.0",
        None,
        "http-hsts-em-falta",
        "loja.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Loja online",
    ),
    (
        "P3",
        "40.0",
        None,
        "tls-versao-antiga",
        "mail.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Serviços internos",
    ),
    (
        "P4",
        "20.5",
        None,
        "tls-certificado-a-expirar",
        "mail.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Serviços internos",
    ),
    (
        "P4",
        "15.0",
        None,
        "http-csp-em-falta",
        "www.exemplo.pt",
        443,
        "nginx",
        "1.18.0",
        False,
        None,
        None,
        "Loja online",
    ),
    ("P4", "12.0", None, "dns-caa-em-falta", "exemplo.pt", None, "", "", False, None, None, ""),
]


def finding(i: int, b: tuple, host: str) -> FindingRow:  # type: ignore[type-arg]
    status = {11: "corrigido", 13: "risco_aceite", 3: "reaberto"}.get(i, "aberto")
    opened = NOW - timedelta(days=(i * 5) % 40 + 2)
    return FindingRow(
        tier=b[0],
        score=Decimal(b[1]),
        cve=b[2],
        rule=b[3],
        confidence="potencial" if i % 4 == 1 else "validado",
        status=status,
        epss=Decimal(b[9]) if b[9] else None,
        cvss=Decimal(b[10]) if b[10] else None,
        kev=b[8],
        first_seen=opened,
        last_seen=NOW,
        hostname=host,
        ip="" if b[5] is None else f"192.0.2.{10 + i % 200}",
        port=b[5],
        protocol="dns" if b[5] is None else "tcp",
        service="dns" if b[5] is None else "https",
        product=b[6],
        version=b[7],
        due=opened + timedelta(days=DAYS[b[0]]) if status in ("aberto", "reaberto") else None,
        owner=b[11],
        domain="exemplo.pt",
        decision_why="O fornecedor de DNS atual não suporta CAA. A migração está marcada para "
        "fevereiro e o registo entra nessa altura, com o resto da zona."
        if i == 13
        else "",
        decision_until=NOW + timedelta(days=40) if i == 13 else None,
    )


def main() -> None:
    out, volume = Path(sys.argv[1]), (sys.argv[2:] or ["normal"])[0]
    out.mkdir(parents=True, exist_ok=True)
    rows = [] if volume == "vazio" else [finding(i, b, b[4]) for i, b in enumerate(BASE)]
    if volume == "grande":
        for n in range(400):
            rows.append(
                finding(100 + n, BASE[(n * 5) % 14], f"servidor-{n:03d}.interno.exemplo.pt")
            )
    rows.sort(key=lambda r: (r.tier, -r.score, r.hostname))
    (out / "relatorio-tecnico.pdf").write_bytes(render_pdf(Export(ORG, NOW, tuple(rows), False)))

    still = [r for r in rows if r.status in ("aberto", "reaberto")]
    scans = [
        ScanSummary(NOW - timedelta(days=7 * i), "exemplo.pt", n, r, f)
        for i, (n, r, f) in enumerate(
            [(2, 1, 1), (0, 0, 4), (3, 0, 2), (1, 0, 0), (6, 0, 3), (9, 0, 0)]
        )
    ]
    (out / "relatorio-executivo.pdf").write_bytes(
        render_executive(
            Executive(
                ORG,
                NOW,
                tuple(
                    OpenFinding(
                        r.tier,
                        r.score,
                        r.cve,
                        r.rule,
                        r.kev,
                        r.hostname,
                        r.port,
                        r.product,
                        r.due is not None and r.due < NOW,
                    )
                    for r in still
                ),
                () if volume == "vazio" else tuple(scans),
                assets=len({r.hostname for r in rows}) + 2,
                fixed_30d=0 if volume == "vazio" else 10,
            )
        )
    )

    surface = []
    for host, i in {r.hostname: n for n, r in enumerate(rows) if r.port}.items():
        ip = f"192.0.2.{10 + i % 200}"
        seen = NOW - timedelta(days=5 if i % 9 == 1 else 200)
        mine = [r for r in still if r.hostname == host]
        for port, service, product in (
            (80, "http", rows[i].product),
            (rows[i].port, "https", rows[i].product),
        ):
            hit = [r for r in mine if r.port == port]
            surface.append(
                SurfaceRow(
                    host,
                    ip,
                    seen,
                    NOW,
                    port,
                    "tcp",
                    {22: "ssh", 6379: "redis"}.get(port or 0, service),
                    product,
                    rows[i].version,
                    "normal",
                    rows[i].owner,
                    len(hit),
                    min((r.tier for r in hit), default=""),
                )
            )
    if surface:
        surface.append(
            SurfaceRow("static.exemplo.pt", "192.0.2.250", NOW - timedelta(days=200), NOW, None)
        )
        # Fechado entretanto: vai para "Não visto no último scan".
        surface.append(
            SurfaceRow(
                "static.exemplo.pt",
                "192.0.2.250",
                NOW - timedelta(days=200),
                NOW - timedelta(days=21),
                8080,
                "tcp",
                "http",
                current=False,
            )
        )
    surface.sort(key=lambda s: (s.hostname, s.port or 0))
    domains = (
        ()
        if volume == "vazio"
        else (
            DomainRow("exemplo.pt", "verified", NOW - timedelta(days=90)),
            DomainRow("exemplo.com", "pending", None),
        )
    )
    (out / "relatorio-superficie.pdf").write_bytes(
        render_surface(Surface(ORG, NOW, domains, tuple(surface)))
    )


if __name__ == "__main__":
    main()
