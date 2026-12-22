"""Relatório da superfície de ataque: conteúdo, segurança do PDF e isolamento."""

from __future__ import annotations

import io
import re
import socket
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from perimetro.reports.surface import DomainRow, Surface, SurfaceRow, load_surface, render_surface

from .test_reports import (
    FORBIDDEN_NAMES,
    INJECTIONS,
    _page_texts,
    _streams,
    _without_streams,
    assert_only_known_operators,
)

AT = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
OLD = AT - timedelta(days=200)


def srv(host: str = "www.exemplo.pt", port: int | None = 443, **kw: Any) -> SurfaceRow:
    base: dict[str, Any] = {
        "ip": "192.0.2.10",
        "first_seen": OLD,
        "last_seen": AT,
        "protocol": "tcp",
    }
    return SurfaceRow(hostname=host, port=port, **{**base, **kw})


def surface(*rows: SurfaceRow, **kw: Any) -> Surface:
    base: dict[str, Any] = {
        "organization": "Exemplo, Lda.",
        "generated_at": AT,
        "domains": (
            DomainRow("exemplo.pt", "verified", OLD),
            DomainRow("exemplo.com", "pending", None),
        ),
        "rows": rows,
    }
    return Surface(**{**base, **kw})


def test_counts_inventory_and_new_names() -> None:
    pages = _page_texts(
        render_surface(
            surface(
                srv(port=80, service="http"),
                srv(
                    service="https", product="nginx", version="1.18.0", open_findings=2, worst="P1"
                ),
                srv("nova.exemplo.pt", None, ip="192.0.2.11", first_seen=AT - timedelta(days=3)),
            )
        )
    )
    texts = [t for p in pages for t in p]
    for value, label in (("2", "nomes"), ("2", "endereços IP"), ("2", "serviços abertos")):
        assert texts[texts.index(label) - 1] == value
    assert "80/tcp" in texts and "nginx 1.18.0" in texts and "sem serviços" in texts
    recent = next(p for p in pages[1:] if "Novo nos últimos 30 dias" in p)
    assert "nova.exemplo.pt" in recent and "2026-12-19" in recent
    assert "www.exemplo.pt" not in recent
    # O nome aparece uma vez por grupo no inventário.
    inventory = next(p for p in pages[1:] if "Inventário" in p)
    assert inventory.count("www.exemplo.pt") == 1
    assert "verificada por TXT" in texts and "por verificar" in texts


def test_what_the_last_scan_did_not_see_is_not_counted_as_open() -> None:
    before = AT - timedelta(days=40)
    pages = _page_texts(
        render_surface(
            surface(
                srv(service="https"),
                srv(port=22, service="ssh", last_seen=before, current=False),
                # Continua a responder, mas já sem serviços.
                srv("api.exemplo.pt", 8080, ip="192.0.2.20", last_seen=before, current=False),
                # O nome deixou de aparecer.
                srv(
                    "velho.exemplo.pt",
                    80,
                    ip="192.0.2.30",
                    last_seen=before,
                    current=False,
                    asset_current=False,
                ),
            )
        )
    )
    texts = [t for p in pages for t in p]
    assert texts[texts.index("nomes") - 1] == "2"
    assert texts[texts.index("serviço aberto") - 1] == "1"
    body = [t for p in pages[1:] for t in p]
    gone = body[body.index("Não visto no último scan") : body.index("Domínios")]
    inventory = body[body.index("Inventário") :]
    assert "api.exemplo.pt" in inventory and "sem serviços" in inventory
    assert "22/tcp" not in inventory and "velho.exemplo.pt" not in inventory
    for value in ("22/tcp", "8080/tcp", "velho.exemplo.pt", "2026-11-12"):
        assert value in gone


def test_empty_surface() -> None:
    texts = [t for p in _page_texts(render_surface(surface(domains=()))) for t in p]
    assert "Nenhum serviço à vista nos scans feitos." in texts
    assert "Nenhum nome novo neste período." in texts and "Sem domínios registados." in texts


def test_name_is_repeated_at_the_top_of_each_page() -> None:
    rows = [srv(port=1000 + i) for i in range(120)]
    pages = [p for p in _page_texts(render_surface(surface(*rows))) if "Produto e versão" in p]
    assert len(pages) > 2
    assert all("www.exemplo.pt" in p for p in pages)
    ports = [t for p in pages for t in p if re.fullmatch(r"1\d{3}/tcp", t)]
    assert len(ports) == 120


@pytest.mark.parametrize("payload", INJECTIONS)
def test_data_cannot_inject_operators(payload: str) -> None:
    evil = srv(
        payload, service=payload, product=payload, version=payload, owner=payload, first_seen=AT
    )
    pdf = render_surface(
        surface(evil, organization=payload, domains=(DomainRow(payload, payload, None),))
    )
    for stream in _streams(pdf):
        assert_only_known_operators(stream)
    skeleton = _without_streams(pdf)
    assert not [n for n in FORBIDDEN_NAMES if n in skeleton]
    assert b"pwned" not in pdf


def test_deterministic_and_no_network_or_files(monkeypatch: pytest.MonkeyPatch) -> None:
    s = surface(srv())
    first = render_surface(s)

    def blocked(*_: Any, **__: Any) -> Any:
        raise AssertionError("acesso a rede ou ficheiros durante a geração")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr("builtins.open", blocked)
    monkeypatch.setattr(io, "open", blocked)
    assert render_surface(s) == first


def test_load_surface_reads_only_the_tenant(db_env: Any) -> None:
    from perimetro.core import manifest as m
    from perimetro.db.session import Database

    from .test_processor import NUCLEI, _msg, _run, _scan
    from .test_scan_changes import NUC

    db = Database(db_env.app_dsn, max_size=2)
    db.open()
    try:
        first = _scan(db, tools=NUC)
        assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
        other = _scan(db, tools=NUC)
        with db.tenant(first.org) as conn:
            mine = load_surface(conn)
            cut = load_surface(conn, limit=0)
        with db.tenant(other.org) as conn:
            theirs = load_surface(conn)
        assert mine.rows and sum(r.open_findings for r in mine.rows) == 2
        assert mine.domains and not mine.truncated
        assert cut.rows == () and cut.truncated
        assert theirs.rows == ()
        assert render_surface(mine).startswith(b"%PDF")
    finally:
        db.close()


def test_closed_service_leaves_the_inventory_after_a_finished_scan(db_env: Any) -> None:
    from perimetro.core import manifest as m
    from perimetro.db.session import Database

    from .test_processor import NMAP, _msg, _run, _scan
    from .test_scan_changes import _next

    only = (m.Tool.NMAP,)
    empty = b'<?xml version="1.0"?><nmaprun></nmaprun>'
    db = Database(db_env.app_dsn, max_size=2)
    db.open()

    def current(org: Any) -> set[tuple[int | None, bool]]:
        with db.tenant(org) as conn:
            return {(r.port, r.current) for r in load_surface(conn).rows}

    try:
        first = _scan(db, tools=only)
        assert _run(db, _msg(first, m.Tool.NMAP, NMAP)) == "ok"
        seen = current(first.org)
        assert seen and all(is_current for _, is_current in seen)
        # Um alvo que não respondeu não prova que o serviço fechou.
        silent = _next(db, first, only)
        _run(db, _msg(silent, m.Tool.NMAP, b"", ran=False, reason="sem resposta", returncode=1))
        assert current(first.org) == seen
        # Um scan concluído que não o encontra, sim.
        assert _run(db, _msg(_next(db, first, only), m.Tool.NMAP, empty)) == "ok"
        assert current(first.org) == {(port, False) for port, _ in seen}
    finally:
        db.close()
