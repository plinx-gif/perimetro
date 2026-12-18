"""Diferenças entre scans: novo, corrigido e reaberto (fase 2, passo 2.1).

O ponto crítico é nunca dar um achado como corrigido sem prova: só quando o scan acabou
sem falhas e a ferramenta de origem analisou mesmo aquele alvo.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator

import pytest

from perimetro.core import manifest as m
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.db.session import Database

from .conftest import DbEnv
from .test_processor import (
    HOST,
    IP,
    KEY,
    NMAP,
    NUCLEI,
    Scan,
    _msg,
    _nuclei_line,
    _one,
    _run,
    _scan,
)


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


ONLY_GIT = _nuclei_line("git-config", "medium", ["config", "git", "exposure"])
NOTHING = b""


def _next(db: Database, first: Scan, tools: tuple[m.Tool, ...], host: str = HOST) -> Scan:
    """Novo scan da mesma organização e domínio."""
    with db.tenant(first.org) as conn:
        row = conn.execute(
            "SELECT domain_id, requested_by FROM perimetro.scan_jobs WHERE id = %s", (first.job,)
        ).fetchone()
    assert row is not None
    job = uuid.uuid4()
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(job),
        org_id=str(first.org),
        scope="exemplo.pt",
        targets=[m.Target(hostname=host, ip=IP, state=S.ACTIVE, tools=tools)],
    )
    with db.tenant(first.org) as conn:
        conn.execute(
            "INSERT INTO perimetro.scan_jobs (id, org_id, domain_id, requested_by, status, "
            "manifest_token) VALUES (%s, %s, %s, %s, 'running', %s)",
            (job, first.org, row["domain_id"], row["requested_by"], m.sign(manifest, KEY)),
        )
    return Scan(first.org, job, "")


def _events(db: Database, scan: Scan) -> list[tuple[str, str]]:
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT e.kind, f.rule FROM perimetro.finding_events e "
            "JOIN perimetro.findings f ON f.id = e.finding_id WHERE e.job_id = %s "
            "ORDER BY f.rule",
            (scan.job,),
        ).fetchall()
    return [(str(r["kind"]), str(r["rule"])) for r in rows]


def _status(db: Database, scan: Scan) -> dict[str, str]:
    with db.tenant(scan.org) as conn:
        rows = conn.execute("SELECT rule, status FROM perimetro.findings").fetchall()
    return {str(r["rule"]): str(r["status"]) for r in rows}


NUC = (m.Tool.NUCLEI,)
CVE, GIT = "CVE-2021-41773", "git-config"


def test_new_fixed_and_reopened_across_three_scans(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _events(db, first) == [("novo", CVE), ("novo", GIT)]

    second = _next(db, first, NUC)
    assert _run(db, _msg(second, m.Tool.NUCLEI, ONLY_GIT)) == "ok"
    assert _events(db, second) == [("corrigido", CVE)]
    assert _status(db, first) == {CVE: "corrigido", GIT: "aberto"}

    third = _next(db, first, NUC)
    assert _run(db, _msg(third, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _events(db, third) == [("reaberto", CVE)]
    assert _status(db, first) == {CVE: "reaberto", GIT: "aberto"}
    # Cada achado fica com o histórico de scans em que foi visto.
    assert _one(db, first.org, "SELECT count(*) FROM perimetro.finding_observations") == 2 + 1 + 2


def test_target_that_did_not_respond_fixes_nothing(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    second = _next(db, first, NUC)
    msg = _msg(second, m.Tool.NUCLEI, NOTHING, ran=False, returncode=None, stdout_b64=None)
    assert _run(db, msg) == "ok"
    assert _events(db, second) == []
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto"}


def test_failed_step_fixes_nothing(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    second = _next(db, first, NUC)
    assert _run(db, _msg(second, m.Tool.NUCLEI, NOTHING, returncode=137)) == "falhou"
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto"}


def test_failure_in_another_tool_fixes_nothing(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    second = _next(db, first, (m.Tool.NMAP, m.Tool.NUCLEI))
    assert _run(db, _msg(second, m.Tool.NUCLEI, NOTHING)) == "ok"
    # O scan ainda não acabou: nada é dado como corrigido a meio.
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto"}
    assert _run(db, _msg(second, m.Tool.NMAP, NMAP, returncode=1)) == "falhou"
    with db.tenant(first.org) as conn:
        job = conn.execute(
            "SELECT status FROM perimetro.scan_jobs WHERE id = %s", (second.job,)
        ).fetchone()
    assert job is not None and job["status"] == "failed"
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto"}


def test_only_the_source_tool_can_fix(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    # Um scan só com nmap analisa o alvo, mas não procura estes achados.
    second = _next(db, first, (m.Tool.NMAP,))
    assert _run(db, _msg(second, m.Tool.NMAP, NMAP)) == "ok"
    # O nmap acrescenta o seu (nginx 1.18 em fim de vida, ADR 0047) e não fecha os outros.
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto", "software-fim-de-vida": "aberto"}


def test_other_target_fixes_nothing(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    second = _next(db, first, NUC, host="outro.exemplo.pt")
    assert _run(db, _msg(second, m.Tool.NUCLEI, NOTHING, hostname="outro.exemplo.pt")) == "ok"
    assert _status(db, first) == {CVE: "aberto", GIT: "aberto"}


def test_human_decisions_are_kept(db: Database) -> None:
    first = _scan(db, tools=NUC)
    assert _run(db, _msg(first, m.Tool.NUCLEI, NUCLEI)) == "ok"
    with db.tenant(first.org) as conn:
        conn.execute(
            "UPDATE perimetro.findings SET status = 'risco_aceite' WHERE rule = %s", (CVE,)
        )
        conn.execute(
            "UPDATE perimetro.findings SET status = 'falso_positivo' WHERE rule = %s", (GIT,)
        )
    second = _next(db, first, NUC)
    assert _run(db, _msg(second, m.Tool.NUCLEI, NOTHING)) == "ok"
    third = _next(db, first, NUC)
    assert _run(db, _msg(third, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _status(db, first) == {CVE: "risco_aceite", GIT: "falso_positivo"}
    assert _events(db, second) == [] and _events(db, third) == []


def test_changes_are_isolated_per_organization(db: Database) -> None:
    a = _scan(db, tools=NUC)
    b = _scan(db, tools=NUC)
    assert _run(db, _msg(a, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _run(db, _msg(b, m.Tool.NUCLEI, NUCLEI)) == "ok"
    a2 = _next(db, a, NUC)
    assert _run(db, _msg(a2, m.Tool.NUCLEI, NOTHING)) == "ok"
    # O scan de A não mexe nos achados de B, mesmo com o mesmo alvo e as mesmas regras.
    assert _status(db, b) == {CVE: "aberto", GIT: "aberto"}
    assert _one(db, b.org, "SELECT count(*) FROM perimetro.finding_events") == 2


def _httpx(headers: dict[str, str]) -> bytes:
    return json.dumps(
        {"host": IP, "port": "443", "scheme": "https", "status_code": 200, "header": headers}
    ).encode()


HTTPX = (m.Tool.HTTPX,)
WEAK = _httpx({})
STRONG = _httpx(
    {
        "strict_transport_security": "max-age=31536000",
        "content_security_policy": "default-src 'self'",
    }
)


def test_web_findings_come_from_httpx_and_only_httpx_fixes_them(db: Database) -> None:
    first = _scan(db, tools=HTTPX)
    assert _run(db, _msg(first, m.Tool.HTTPX, WEAK)) == "ok"
    assert _status(db, first) == {"http-csp-em-falta": "aberto", "http-hsts-em-falta": "aberto"}
    assert _one(
        db, first.org, "SELECT array_agg(DISTINCT source_tool) FROM perimetro.findings"
    ) == ["httpx"]
    assert _one(db, first.org, "SELECT array_agg(DISTINCT tier) FROM perimetro.findings") == ["P4"]
    # Um scan só com nuclei ao mesmo alvo não prova nada sobre cabeçalhos.
    second = _next(db, first, NUC)
    assert _run(db, _msg(second, m.Tool.NUCLEI, NOTHING)) == "ok"
    assert set(_status(db, first).values()) == {"aberto"}
    # O cliente corrige: o httpx volta a ver o alvo e os cabeçalhos estão lá.
    third = _next(db, first, HTTPX)
    assert _run(db, _msg(third, m.Tool.HTTPX, STRONG)) == "ok"
    assert _events(db, third) == [
        ("corrigido", "http-csp-em-falta"),
        ("corrigido", "http-hsts-em-falta"),
    ]
