"""Corpus de regressão das deteções (fase 6, passo 6.5).

Cada caso em tests/corpus/ é a saída real das ferramentas para um alvo típico (nmap,
httpx, nuclei, jsscan) ou as respostas DNS de um domínio, com os achados esperados em
``esperado.json``. Uma mudança no parser, nas regras ou na prioridade que altere o que um
cliente vê faz o teste falhar e obriga a rever o ficheiro esperado no mesmo commit.

Para regenerar depois de uma mudança intencional (e rever o diff):

    PERIMETRO_CORPUS_ATUALIZAR=1 pytest tests/test_corpus.py
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from perimetro.core import manifest as m
from perimetro.db.session import Database
from perimetro.dnscheck.checks import run_all

from .conftest import DbEnv
from .test_dnscheck import FakeDns
from .test_processor import _msg, _run, _scan

CORPUS = Path(__file__).parent / "corpus"
UPDATE = os.environ.get("PERIMETRO_CORPUS_ATUALIZAR") == "1"
TOOLS = (
    ("nmap.xml", m.Tool.NMAP),
    ("httpx.jsonl", m.Tool.HTTPX),
    ("nuclei.jsonl", m.Tool.NUCLEI),
    ("jsscan.jsonl", m.Tool.JSSCAN),
)
SERVICE_CASES = sorted(p.name for p in (CORPUS / "servicos").iterdir() if p.is_dir())
DNS_CASES = sorted(
    p.stem for p in (CORPUS / "dns").glob("*.json") if not p.name.endswith(".esperado.json")
)


def _compare(path: Path, found: Any) -> None:
    if UPDATE:
        path.write_text(json.dumps(found, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        return
    assert path.exists(), f"falta {path.name}: correr com PERIMETRO_CORPUS_ATUALIZAR=1"
    assert found == json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


@pytest.mark.parametrize("case", SERVICE_CASES)
def test_service_case(db: Database, case: str) -> None:
    folder = CORPUS / "servicos" / case
    present = [(f, tool) for f, tool in TOOLS if (folder / f).exists()]
    scan = _scan(db, tuple(tool for _, tool in present))
    for name, tool in present:
        assert _run(db, _msg(scan, tool, (folder / name).read_bytes())) == "ok", name
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT rule, cve, tier, confidence, status FROM perimetro.findings "
            "ORDER BY rule, cve NULLS FIRST"
        ).fetchall()
        job = conn.execute("SELECT status FROM perimetro.scan_jobs").fetchone()
    assert job is not None and job["status"] == "done"
    found = [{k: r[k] for k in ("rule", "cve", "tier", "confidence", "status")} for r in rows]
    _compare(folder / "esperado.json", found)


@pytest.mark.parametrize("case", DNS_CASES)
def test_dns_case(case: str) -> None:
    data = json.loads((CORPUS / "dns" / f"{case}.json").read_text(encoding="utf-8"))
    records = {(str(n), str(t)): tuple(v) for n, t, v in data["registos"]}
    dns_ = FakeDns(records, nodata=set(data["sem_dados"]), error=set(data["erro"]))
    report = run_all(data["dominio"], data["nomes"], dns_)
    found = sorted(
        ({"rule": i.rule, "tier": i.tier, "hostname": i.hostname} for i in report.issues),
        key=lambda x: (x["rule"], x["hostname"] or ""),
    )
    _compare(CORPUS / "dns" / f"{case}.esperado.json", found)


def test_every_case_has_its_expected_file() -> None:
    for case in SERVICE_CASES:
        assert (CORPUS / "servicos" / case / "esperado.json").exists(), case
    for case in DNS_CASES:
        assert (CORPUS / "dns" / f"{case}.esperado.json").exists(), case
