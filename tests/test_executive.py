"""Relatório executivo: ações agrupadas, evolução, segurança do PDF e isolamento."""

from __future__ import annotations

import builtins
import io
import os
import re
import shutil
import socket
import subprocess
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from perimetro.reports.executive import (
    Executive,
    OpenFinding,
    ScanSummary,
    action_text,
    render_executive,
    top_actions,
    verdict,
)

from .test_reports import (
    FORBIDDEN_NAMES,
    INJECTIONS,
    _streams,
    _tokens,
    _without_streams,
    assert_only_known_operators,
)

AT = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


def finding(**kw: Any) -> OpenFinding:
    base: dict[str, Any] = {
        "tier": "P1",
        "score": Decimal("97.5"),
        "cve": "CVE-2024-3400",
        "rule": None,
        "kev": True,
        "hostname": "vpn.exemplo.pt",
        "port": 443,
        "product": "PAN-OS",
    }
    base.update(kw)
    return OpenFinding(**base)


def report(*findings: OpenFinding, scans: tuple[ScanSummary, ...] = (), **kw: Any) -> Executive:
    base: dict[str, Any] = {
        "organization": "Exemplo, Lda.",
        "generated_at": AT,
        "open_findings": findings,
        "scans": scans,
        "assets": 12,
        "fixed_30d": 3,
    }
    base.update(kw)
    return Executive(**base)


def _text(pdf: bytes) -> str:
    out = []
    for stream in _streams(pdf):
        out += [s.decode("cp1252") for s in _tokens(stream)[1]]
    return "\n".join(out)


# --- Ações --------------------------------------------------------------------------


def test_actions_group_by_fix_and_order_by_priority_then_reach() -> None:
    csp = [
        finding(
            tier="P4",
            score=Decimal(10),
            cve=None,
            rule="http-csp-em-falta",
            kev=False,
            hostname=f"h{i}.exemplo.pt",
        )
        for i in range(6)
    ]
    hsts = finding(tier="P4", score=Decimal(10), cve=None, rule="http-hsts-em-falta", kev=False)
    git = [
        finding(tier="P1", score=Decimal(90), cve=None, rule="git-config", kev=False, hostname=h)
        for h in ("a.exemplo.pt", "b.exemplo.pt", "a.exemplo.pt")
    ]
    kev = finding()
    acts = top_actions([kev, *git, hsts, *csp])
    assert [a.tier for a in acts] == ["P1", "P1", "P4", "P4"]
    assert acts[0].text.startswith("Atualizar PAN-OS") and acts[0].kev
    assert acts[1].text.startswith("Bloquear o acesso a /.git")
    assert acts[1].hosts == ["a.exemplo.pt:443", "b.exemplo.pt:443"]  # sem repetidos
    assert acts[1].findings == 3
    # Mesma prioridade e pontuação: primeiro a ação que resolve mais ativos.
    assert acts[2].text.startswith("Definir uma Content-Security-Policy")
    assert len(acts[2].hosts) == 6


def test_group_is_kev_if_any_finding_is() -> None:
    plain = finding(kev=False, hostname="a.pt")
    listed = finding(kev=True, hostname="b.pt")
    (act,) = top_actions([plain, listed])
    assert act.kev and len(act.hosts) == 2


def test_only_ten_actions() -> None:
    many = [finding(cve=f"CVE-2026-{i:05d}") for i in range(30)]
    assert len(top_actions(many)) == 10


def test_group_takes_the_worst_priority_of_its_findings() -> None:
    low = finding(tier="P3", score=Decimal(40), cve=None, rule="x", kev=False, hostname="a.pt")
    high = finding(tier="P2", score=Decimal(70), cve=None, rule="x", kev=False, hostname="b.pt")
    other = finding(tier="P2", score=Decimal(60), cve=None, rule="y", kev=False)
    acts = top_actions([low, high, other])
    assert [(a.text, a.tier) for a in acts] == [
        ("Rever e corrigir: x", "P2"),
        ("Rever e corrigir: y", "P2"),
    ]


def test_action_texts() -> None:
    # A exploração confirmada (KEV) é uma etiqueta do grupo, não parte da frase.
    assert action_text(finding()) == "Atualizar PAN-OS para uma versão corrigida (CVE-2024-3400)"
    assert action_text(finding(kev=False, product="")) == (
        "Aplicar a correção do fornecedor (CVE-2024-3400)"
    )
    assert action_text(finding(cve=None, rule="tls-versao-antiga")).startswith("Desativar")
    assert action_text(finding(cve=None, rule=None)) == "Rever e corrigir: achado sem regra"
    # Texto vindo do alvo (produto) é limpo: sem controlos nem bidi.
    assert "\n" not in action_text(finding(product="nginx\n\u202eevil"))


def test_verdict() -> None:
    zero = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    assert verdict({**zero, "P1": 1}).startswith("Há problemas P1")
    assert verdict({**zero, "P2": 1}).startswith("Sem P1")
    assert verdict({**zero, "P4": 1}).startswith("Sem problemas urgentes")
    assert verdict(zero) == "Sem problemas em aberto nos ativos analisados."


# --- Conteúdo -----------------------------------------------------------------------


def test_report_content() -> None:
    scans = (
        ScanSummary(AT - timedelta(days=1), "exemplo.pt", 2, 0, 1),
        ScanSummary(AT - timedelta(days=8), "exemplo.pt", 5, 1, 0),
    )
    text = _text(
        render_executive(
            report(
                finding(), finding(tier="P3", cve=None, rule="git-config", kev=False), scans=scans
            )
        )
    )
    assert "Relatório executivo" in text and "Exemplo, Lda." in text
    assert "15 de dezembro de 2026, 10:00 UTC" in text
    assert "Há problemas P1" in text
    assert "problemas em aberto\nem 1 de 12 ativos analisados" in text
    # Distribuição por prioridade: rótulo, nome e contagem de cada uma.
    assert "P1\nUrgente\n1\nP2\nAlta\n0\nP3\nMédia\n1\nP4\nBaixa\n0" in text
    assert "1 problema está na lista KEV da CISA" in text
    assert "Nos últimos 30 dias foram corrigidos 3 problemas." in text
    assert "o prazo da prioridade" not in text
    assert "1\nP1\nAtualizar PAN-OS" in text
    assert "2\nP3\nBloquear o acesso a /.git" in text
    assert "Onde: vpn.exemplo.pt:443" in text
    assert "Exploração confirmada (lista KEV)" in text
    # Gráfico de evolução: do mais antigo para o mais recente, com os valores escritos.
    assert "5 + 1\n0\n7 dez\nexemplo.pt\n2\n1\n14 dez\nexemplo.pt" in text


def test_empty_report() -> None:
    text = _text(render_executive(report()))
    assert "Sem problemas em aberto" in text
    assert "Nada a fazer neste momento." in text
    assert "Ainda não há scans terminados." in text


def test_many_hosts_are_summarised_and_long_report_paginates() -> None:
    hosts = [finding(hostname=f"h{i}.exemplo.pt") for i in range(9)]
    text = _text(render_executive(report(*hosts)))
    assert "e mais 5" in text
    many = [finding(cve=f"CVE-2026-{i:05d}", product="p" * 400) for i in range(10)]
    scans = tuple(ScanSummary(AT, "x.pt", 1, 1, 1) for _ in range(8))
    pdf = render_executive(report(*many, scans=scans))
    pages = int(re.search(rb"/Count (\d+)", pdf).group(1))  # type: ignore[union-attr]
    assert pages >= 1
    assert f"Página {pages} de {pages}" in _text(pdf)


# --- Segurança do PDF ---------------------------------------------------------------


@pytest.mark.parametrize("payload", INJECTIONS)
def test_data_cannot_inject_operators(payload: str) -> None:
    evil = finding(hostname=payload, product=payload, cve=None, rule=payload)
    scan = ScanSummary(AT, payload, 1, 0, 0)
    pdf = render_executive(report(evil, scans=(scan,), organization=payload))
    for stream in _streams(pdf):
        assert_only_known_operators(stream)
    assert b"JavaScript" not in pdf and b"pwned" not in pdf


def test_no_active_content_and_valid_xref() -> None:
    pdf = render_executive(report(finding()))
    skeleton = _without_streams(pdf)
    for name in FORBIDDEN_NAMES:
        assert name not in skeleton, name
    startxref = int(re.findall(rb"startxref\n(\d+)\n", pdf)[-1])
    assert pdf[startxref:].startswith(b"xref\n")
    assert pdf.endswith(b"%%EOF\n")


def test_deterministic_and_no_network_or_files(monkeypatch: pytest.MonkeyPatch) -> None:
    r = report(finding(product="http://169.254.169.254/latest/meta-data/"))
    first = render_executive(r)

    def blocked(*_: Any, **__: Any) -> Any:
        raise AssertionError("acesso a rede ou ficheiros durante a geração")

    for target, name in (
        (socket, "socket"),
        (socket, "create_connection"),
        (socket, "getaddrinfo"),
        (builtins, "open"),
        (io, "open"),
    ):
        monkeypatch.setattr(target, name, blocked)
    assert render_executive(r) == first
    assert render_executive(replace(r, organization="Outra")) != first


def test_readable_by_poppler(tmp_path: Path) -> None:
    if shutil.which("pdftotext") is None:
        if os.environ.get("CI"):
            pytest.fail("pdftotext em falta no CI")
        pytest.skip("poppler-utils não instalado")
    path = tmp_path / "e.pdf"
    path.write_bytes(render_executive(report(finding(), organization="Organização Ótima")))
    exe = shutil.which("pdftotext")
    assert exe is not None
    result = subprocess.run(  # noqa: S603 - ferramenta de teste, argumentos fixos
        [exe, "-layout", str(path), "-"], capture_output=True, check=True, timeout=30
    )
    assert b"Error" not in result.stderr
    text = result.stdout.decode("utf-8")
    assert re.search(r"Organização\s+Organização Ótima", text)
    assert "O que corrigir primeiro" in text


# --- Com a BD real ------------------------------------------------------------------


def test_load_executive_reads_only_the_tenant(db_env: Any) -> None:
    from perimetro.core import manifest as m
    from perimetro.db.session import Database
    from perimetro.reports.executive import load_executive

    from .test_processor import NUCLEI, _msg, _run, _scan
    from .test_scan_changes import NUC, ONLY_GIT, _next

    db = Database(db_env.app_dsn, max_size=2)
    db.open()
    try:
        first = _scan(db, tools=NUC)
        assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
        second = _next(db, first, NUC)
        assert _run(db, _msg(second, m.Tool.NUCLEI, ONLY_GIT)) == "ok"
        other = _scan(db, tools=NUC)
        with db.tenant(first.org) as conn:
            rep = load_executive(conn)
        assert [f.rule or f.cve for f in rep.open_findings] == ["git-config"]
        assert [(s.new, s.reopened, s.fixed) for s in rep.scans] == [(0, 0, 1), (2, 0, 0)]
        assert rep.fixed_30d == 1 and rep.assets == 1
        # Um scan por terminar não entra na evolução; uma correção antiga não conta.
        running = _next(db, first, NUC)
        import psycopg

        with psycopg.connect(db_env.admin_dsn, dbname=db_env.dbname, autocommit=True) as admin:
            admin.execute(
                "UPDATE perimetro.finding_events SET at = now() - interval '31 days' "
                "WHERE org_id = %s",
                (first.org,),
            )
            # Um scan falhado também tem fim, mas não conta como evolução.
            admin.execute(
                "UPDATE perimetro.scan_jobs SET status = 'failed', finished_at = now() "
                "WHERE id = %s",
                (running.job,),
            )
        with db.tenant(first.org) as conn:
            later = load_executive(conn)
        assert len(later.scans) == 2 and later.fixed_30d == 0
        with db.tenant(other.org) as conn:
            empty = load_executive(conn)
        assert empty.open_findings == () and empty.scans == () and empty.fixed_30d == 0
    finally:
        db.close()


def test_iso_and_nis2_section() -> None:
    text = _text(
        render_executive(
            report(
                finding(),
                finding(cve=None, rule="dns-dmarc-em-falta", tier="P2", kev=False, port=None),
                finding(cve=None, rule="dns-spf-em-falta", tier="P3", kev=False, port=None),
            )
        )
    )
    assert "ISO 27001 e NIS2" in text
    assert "ISO A.8.8" in text and "Gestão de vulnerabilidades técnicas" in text
    assert "ISO A.5.14" in text and "2 problemas" in text
    assert "NIS2 21.º(2)(e)" in text
    assert "não é uma" in text  # nunca uma declaração de conformidade
    assert "Nenhum controlo posto em causa" in _text(render_executive(report()))


def test_overdue_findings_are_counted() -> None:
    text = _text(render_executive(report(finding(overdue=True), finding(overdue=True), finding())))
    assert "2 problemas passaram o prazo da prioridade (P1 3 dias, P2 7, P3 30, P4 90)." in text
    text = _text(render_executive(report(finding(overdue=True))))
    assert "1 problema passou o prazo da prioridade" in text
