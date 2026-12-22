"""Processador de resultados contra um PostgreSQL real e um worker hostil."""

from __future__ import annotations

import base64
import json
import secrets
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from perimetro.core import manifest as m
from perimetro.core.crypto import MasterKey
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.core.queue import OutcomeMessage, ResultMessage
from perimetro.db.admin import create_organization
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Database
from perimetro.intel.edge import KevRecord
from perimetro.processor.process import CveIntel, _step_reason, process_result

from .conftest import DbEnv

MASTER = MasterKey("kek-1", secrets.token_bytes(32))
_PRIVATE = Ed25519PrivateKey.generate()
KEY = m.SigningKey("orq-1", _PRIVATE)
KEYRING = {"orq-1": _PRIVATE.public_key()}
IP = "81.92.200.10"
HOST = "www.exemplo.pt"

NMAP = (
    b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun><host>'
    b'<address addr="81.92.200.10" addrtype="ipv4"/><ports>'
    b'<port protocol="tcp" portid="443"><state state="open"/>'
    b'<service name="http" product="nginx" version="1.18.0">'
    b"<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service></port>"
    b'<port protocol="tcp" portid="22"><state state="closed"/></port>'
    b"</ports></host></nmaprun>"
)


def _nuclei_line(template: str, severity: str, tags: list[str], cve: str | None = None) -> bytes:
    return json.dumps(
        {
            "template-id": template,
            "info": {
                "name": template,
                "severity": severity,
                "tags": tags,
                "classification": {
                    "cve-id": [cve] if cve else None,
                    "cvss-score": 9.8 if cve else None,
                },
            },
            "ip": IP,
            "port": "443",
            "matched-at": f"https://{IP}:443/x",
            "extracted-results": ["admin:palavra-passe-do-cliente"],
        }
    ).encode()


NUCLEI = b"\n".join(
    [
        _nuclei_line("git-config", "medium", ["config", "git", "exposure"]),
        _nuclei_line("CVE-2021-41773", "critical", ["cve", "apache"], "CVE-2021-41773"),
        _nuclei_line("tech-detect", "info", ["tech"]),
    ]
)


@dataclass
class Scan:
    org: uuid.UUID
    job: uuid.UUID
    token: str


class FakeIntel:
    def lookup(self, cve: str) -> CveIntel | None:
        return (
            CveIntel(in_kev=True, kev_date_added="2021-11-03") if cve == "CVE-2021-41773" else None
        )

    def kev_snapshot(self) -> tuple[str | None, tuple[KevRecord, ...]]:
        today = date.today()
        return "2026.12.16", (
            KevRecord("CVE-2026-24858", "Fortinet", "Multiple Products", today, False),
            KevRecord("CVE-2024-21762", "Fortinet", "FortiOS", date(2024, 2, 9), True),
            KevRecord("CVE-2021-41773", "Apache", "HTTP Server", date(2021, 11, 3), False),
        )


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _scan(
    db: Database, tools: tuple[m.Tool, ...] = (m.Tool.NMAP, m.Tool.HTTPX, m.Tool.NUCLEI)
) -> Scan:
    user = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
    org = create_organization(db, MASTER, "Org", user)
    job = uuid.uuid4()
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(job),
        org_id=str(org),
        scope="exemplo.pt",
        targets=[m.Target(hostname=HOST, ip=IP, state=S.ACTIVE, tools=tools)],
    )
    token = m.sign(manifest, KEY)
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, 'exemplo.pt', %s) "
            "RETURNING id",
            (org, secrets.token_hex(16)),
        ).fetchone()
        assert dom is not None
        conn.execute(
            "INSERT INTO perimetro.scan_jobs (id, org_id, domain_id, requested_by, status, "
            "manifest_token) VALUES (%s, %s, %s, %s, 'running', %s)",
            (job, org, dom["id"], user, token),
        )
    return Scan(org, job, token)


def _msg(scan: Scan, tool: m.Tool, stdout: bytes, **over: object) -> ResultMessage:
    outcome: dict[str, object] = {
        "hostname": HOST,
        "ip": IP,
        "ran": True,
        "reason": "executado",
        "returncode": 0,
        "stdout_b64": base64.b64encode(stdout).decode(),
    }
    outcome.update(over)
    return ResultMessage(
        job_id=str(scan.job),
        org_id=str(scan.org),
        tool=tool,
        outcomes=(OutcomeMessage.model_validate(outcome),),
    )


def _run(db: Database, msg: ResultMessage) -> str:
    return process_result(db, KEYRING, MASTER, msg, intel=FakeIntel()).status


def _one(db: Database, org: uuid.UUID, sql: str) -> object:
    with db.tenant(org) as conn:
        row = conn.execute(sql).fetchone()
    assert row is not None
    return next(iter(row.values()))


def test_full_scan_writes_services_findings_and_closes_job(db: Database) -> None:
    scan = _scan(db)
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "ok"
    assert _one(db, scan.org, "SELECT status FROM perimetro.scan_jobs") == "running"
    httpx = json.dumps(
        {
            "host": IP,
            "port": "443",
            "scheme": "https",
            "status_code": 200,
            "webserver": "nginx/1.18.0",
            "header": {
                "strict_transport_security": "max-age=31536000",
                "content_security_policy": "default-src 'self'",
            },
        }
    ).encode()
    assert _run(db, _msg(scan, m.Tool.HTTPX, httpx)) == "ok"
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "ok"

    with db.tenant(scan.org) as conn:
        services = conn.execute(
            "SELECT port, service, product, version FROM perimetro.services"
        ).fetchall()
        findings = conn.execute(
            "SELECT id, rule, cve, tier, rationale, evidence_enc FROM perimetro.findings ORDER BY tier"
        ).fetchall()
        job = conn.execute("SELECT status, finished_at FROM perimetro.scan_jobs").fetchone()
        cipher = tenant_cipher(conn, MASTER, scan.org)
    # Porta fechada não entra; o httpx não apaga produto/versão do nmap.
    assert services == [{"port": 443, "service": "https", "product": "nginx", "version": "1.18.0"}]
    # O informativo (tech-detect) não é achado; KEV e ficheiro sensível ficam em P1. O
    # nginx 1.18 está em fim de vida há mais de um ano (ADR 0047): P2.
    assert sorted((f["rule"], f["cve"], f["tier"]) for f in findings) == [
        ("CVE-2021-41773", "CVE-2021-41773", "P1"),
        ("git-config", None, "P1"),
        ("software-fim-de-vida", None, "P2"),
    ]
    kev = next(f for f in findings if f["cve"])
    assert any("KEV" in r for r in kev["rationale"])  # type: ignore[union-attr]
    evidence = json.loads(cipher.decrypt("evidence", kev["id"], kev["evidence_enc"]))  # type: ignore[arg-type]
    assert evidence["extraido"] == ["admi… (30 car.)"]
    assert job is not None and job["status"] == "done" and job["finished_at"] is not None


def test_org_id_from_worker_is_never_trusted(db: Database) -> None:
    victim = _scan(db)
    other = _scan(db)
    forged = _msg(victim, m.Tool.NMAP, NMAP).model_copy(update={"org_id": str(other.org)})
    assert _run(db, forged) == "rejeitado"
    for org in (victim.org, other.org):
        assert _one(db, org, "SELECT count(*) FROM perimetro.services") == 0
    assert (
        _one(
            db,
            victim.org,
            "SELECT count(*) FROM perimetro.audit_log WHERE action = 'scan.relatorio_rejeitado'",
        )
        == 1
    )
    # O passo não ficou ocupado: o resultado verdadeiro continua a ser aceite.
    assert _run(db, _msg(victim, m.Tool.NMAP, NMAP)) == "ok"


def test_target_or_tool_outside_plan_is_rejected(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NMAP,))
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "rejeitado"
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP, ip="81.92.200.11")) == "rejeitado"
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP, hostname="admin.exemplo.pt")) == "rejeitado"
    assert _one(db, scan.org, "SELECT count(*) FROM perimetro.scan_steps") == 0


def test_duplicate_step_is_rejected(db: Database) -> None:
    scan = _scan(db)
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "ok"
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "rejeitado"


def test_nonzero_exit_is_a_failed_step_and_fails_the_job(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI, returncode=137)) == "falhou"
    assert _one(db, scan.org, "SELECT count(*) FROM perimetro.findings") == 0
    assert _one(db, scan.org, "SELECT status FROM perimetro.scan_jobs") == "failed"
    assert _one(db, scan.org, "SELECT reason FROM perimetro.scan_steps") == (
        f"código de saída 137 em {HOST}"
    )


def test_hostile_output_writes_nothing(db: Database) -> None:
    scan = _scan(db)
    evil = NMAP.replace(b"81.92.200.10", b"10.0.0.1")
    assert _run(db, _msg(scan, m.Tool.NMAP, evil)) == "rejeitado"
    assert _run(db, _msg(scan, m.Tool.NUCLEI, b"{nao e json")) == "rejeitado"
    assert _run(db, _msg(scan, m.Tool.HTTPX, b"", stdout_b64="%%%")) == "rejeitado"
    for table in ("assets", "services", "findings", "scan_steps"):
        assert _one(db, scan.org, f"SELECT count(*) FROM perimetro.{table}") == 0  # noqa: S608


def test_tampered_stored_plan_and_unknown_job_are_rejected(db: Database) -> None:
    scan = _scan(db)
    other_key = m.SigningKey("orq-1", Ed25519PrivateKey.generate())
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(scan.job),
        org_id=str(scan.org),
        scope="exemplo.pt",
        targets=[m.Target(hostname=HOST, ip=IP, state=S.ACTIVE, tools=(m.Tool.NMAP,))],
    )
    with db.tenant(scan.org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET manifest_token = %s", (m.sign(manifest, other_key),)
        )
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "rejeitado"
    ghost = Scan(scan.org, uuid.uuid4(), scan.token)
    assert _run(db, _msg(ghost, m.Tool.NMAP, NMAP)) == "rejeitado"


def test_results_after_job_finished_are_rejected(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NMAP,))
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "ok"
    assert _one(db, scan.org, "SELECT status FROM perimetro.scan_jobs") == "done"
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "rejeitado"


def test_fixed_finding_reopens_on_new_detection(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "ok"
    with db.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.findings SET status = 'corrigido'")
    # Novo scan da mesma organização encontra o mesmo achado.
    with db.tenant(scan.org) as conn:
        dom = conn.execute("SELECT domain_id, requested_by FROM perimetro.scan_jobs").fetchone()
    assert dom is not None
    job2 = uuid.uuid4()
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(job2),
        org_id=str(scan.org),
        scope="exemplo.pt",
        targets=[m.Target(hostname=HOST, ip=IP, state=S.ACTIVE, tools=(m.Tool.NUCLEI,))],
    )
    with db.tenant(scan.org) as conn:
        conn.execute(
            "INSERT INTO perimetro.scan_jobs (id, org_id, domain_id, requested_by, status, "
            "manifest_token) VALUES (%s, %s, %s, %s, 'running', %s)",
            (job2, scan.org, dom["domain_id"], dom["requested_by"], m.sign(manifest, KEY)),
        )
    assert _run(db, _msg(Scan(scan.org, job2, ""), m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert (
        _one(db, scan.org, "SELECT count(*) FROM perimetro.findings WHERE status = 'reaberto'") == 2
    )


def test_service_drops_garbage_and_processes_valid_messages(db: Database) -> None:
    from perimetro.processor.service import handle_message

    assert handle_message(db, KEYRING, MASTER, b"{lixo") == "invalida"
    assert handle_message(db, KEYRING, MASTER, b'{"job_id": "x"}') == "invalida"
    # ADR 0025: JSON aninhado em profundidade é descartado, não derruba o serviço.
    assert handle_message(db, KEYRING, MASTER, b"[" * 50_000) == "invalida"
    scan = _scan(db, tools=(m.Tool.NMAP,))
    raw = _msg(scan, m.Tool.NMAP, NMAP).model_dump_json().encode()
    assert handle_message(db, KEYRING, MASTER, raw) == "ok"


def test_service_retries_when_db_is_down(db: Database) -> None:
    import psycopg

    from perimetro.processor import service

    calls: list[int] = []

    def flaky(*_a: object, **_k: object) -> object:
        calls.append(1)
        raise psycopg.OperationalError("caiu")

    scan = _scan(db, tools=(m.Tool.NMAP,))
    raw = _msg(scan, m.Tool.NMAP, NMAP).model_dump_json().encode()
    original = service.process_result
    service.process_result = flaky  # type: ignore[assignment]
    try:
        assert service.handle_message(db, KEYRING, MASTER, raw, sleep=lambda _s: None) == "adiado"
    finally:
        service.process_result = original
    assert len(calls) == service.RETRIES


def test_service_survives_unexpected_errors(db: Database) -> None:
    from perimetro.processor import service

    def broken(*_a: object, **_k: object) -> object:
        raise TypeError("inesperado")

    scan = _scan(db, tools=(m.Tool.NMAP,))
    raw = _msg(scan, m.Tool.NMAP, NMAP).model_dump_json().encode()
    original = service.process_result
    service.process_result = broken  # type: ignore[assignment]
    try:
        assert service.handle_message(db, KEYRING, MASTER, raw) == "erro"
    finally:
        service.process_result = original


FORTIGATE = NMAP.replace(
    b'product="nginx" version="1.18.0"', b'product="Fortinet FortiGate"'
).replace(b"<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe>", b"<cpe>cpe:/o:fortinet:fortios</cpe>")


def test_edge_product_in_kev_becomes_potential_p1(db: Database) -> None:
    """FortiGate visto pelo nmap, com uma entrada do KEV de hoje: P1 a pedir confirmação
    da versão, sem provas e com a versão do KEV registada (ADR 0033)."""
    scan = _scan(db, (m.Tool.NMAP,))
    assert _run(db, _msg(scan, m.Tool.NMAP, FORTIGATE)) == "ok"
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT rule, tier, confidence, kev_version, source_tool, evidence_enc, rationale "
            "FROM perimetro.findings"
        ).fetchall()
        events = conn.execute("SELECT kind FROM perimetro.finding_events").fetchall()
    assert len(rows) == 1
    f = rows[0]
    assert (f["rule"], f["tier"], f["confidence"]) == ("produto_borda_kev", "P1", "potencial")
    assert (f["kev_version"], f["source_tool"], f["evidence_enc"]) == ("2026.12.16", "nmap", None)
    text = " ".join(f["rationale"])  # type: ignore[arg-type]
    assert "CVE-2026-24858" in text and "confirmar" in text
    assert [e["kind"] for e in events] == ["novo"]


def test_edge_product_same_finding_from_nmap_and_httpx(db: Database) -> None:
    """O mesmo produto visto pelo nmap e pelo título do httpx é um só achado."""
    scan = _scan(db, (m.Tool.NMAP, m.Tool.HTTPX))
    assert _run(db, _msg(scan, m.Tool.NMAP, FORTIGATE)) == "ok"
    httpx = json.dumps(
        {"host": IP, "port": "443", "scheme": "https", "status_code": 200, "title": "FortiGate"}
    ).encode()
    assert _run(db, _msg(scan, m.Tool.HTTPX, httpx)) == "ok"
    assert (
        _one(
            db, scan.org, "SELECT count(*) FROM perimetro.findings WHERE rule = 'produto_borda_kev'"
        )
        == 1
    )
    # O scan acabou bem e o produto continua visível: não passa a corrigido.
    assert _one(db, scan.org, "SELECT status FROM perimetro.findings") == "aberto"


def test_unknown_product_or_no_kev_gives_no_edge_finding(db: Database) -> None:
    scan = _scan(db, (m.Tool.NMAP,))
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "ok"  # nginx não é de borda
    edge_only = "SELECT count(*) FROM perimetro.findings WHERE rule = 'produto_borda_kev'"
    assert _one(db, scan.org, edge_only) == 0
    scan = _scan(db, (m.Tool.NMAP,))
    status = process_result(db, KEYRING, MASTER, _msg(scan, m.Tool.NMAP, FORTIGATE)).status
    assert status == "ok"  # sem feeds (NoIntel): nada a cruzar
    assert _one(db, scan.org, "SELECT count(*) FROM perimetro.findings") == 0


def _js_line(**row: object) -> bytes:
    return json.dumps(row).encode() + b"\n"


JSSCAN = (
    _js_line(
        tipo="segredo",
        porta=443,
        url="/js/app.js",
        regra="stripe",
        impressao="a1b2c3d4e5f60718",
        amostra="sk_live_…dc (32 car.)",
    )
    + _js_line(tipo="sourcemap", porta=443, url="/js/app.js.map", fontes=12, codigo=True)
    + _js_line(tipo="resumo", porta=443, pedidos=5, scripts=2)
)


def test_jsscan_secrets_and_maps_become_findings_without_the_value(db: Database) -> None:
    scan = _scan(db, (m.Tool.JSSCAN,))
    assert _run(db, _msg(scan, m.Tool.JSSCAN, JSSCAN)) == "ok"
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT rule, tier, source_tool, rationale FROM perimetro.findings ORDER BY tier"
        ).fetchall()
        job = conn.execute(
            "SELECT status FROM perimetro.scan_jobs WHERE id = %s", (scan.job,)
        ).fetchone()
    assert [(r["rule"], r["tier"], r["source_tool"]) for r in rows] == [
        ("segredo-stripe", "P1", "jsscan"),
        ("source-map-exposto", "P3", "jsscan"),
    ]
    assert any("/js/app.js" in line for line in rows[0]["rationale"])
    assert job is not None and job["status"] == "done"
    # A mesma chave no scan seguinte é o mesmo achado; outra chave é outro achado.
    scan2 = _scan(db, (m.Tool.JSSCAN,))
    assert _run(db, _msg(scan2, m.Tool.JSSCAN, JSSCAN.replace(b"a1b2", b"ffff"))) == "ok"
    assert _one(db, scan2.org, "SELECT count(*) FROM perimetro.findings") == 2


def test_jsscan_hostile_output_is_rejected(db: Database) -> None:
    scan = _scan(db, (m.Tool.JSSCAN,))
    bad = _js_line(tipo="segredo", porta=443, url="/a", regra="stripe", impressao="SEGREDO")
    assert _run(db, _msg(scan, m.Tool.JSSCAN, bad)) == "rejeitado"
    assert _one(db, scan.org, "SELECT count(*) FROM perimetro.findings") == 0


CDN_IP = "104.16.1.1"
ORIGIN = "origem.exemplo.pt"


def _httpx_row(ip: str, *, title: str, body: str, **extra: object) -> dict[str, object]:
    row: dict[str, object] = {
        "host": ip,
        "port": "443",
        "scheme": "https",
        "status_code": 200,
        "title": title,
        "webserver": "nginx",
        "hash": {"body_mmh3": body},
        "header": {
            "strict_transport_security": "max-age=31536000",
            "content_security_policy": "default-src 'self'",
        },
    }
    row.update(extra)
    return row


def _two_hosts(db: Database) -> Scan:
    user = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
    org = create_organization(db, MASTER, "Org", user)
    job = uuid.uuid4()
    targets = [
        m.Target(hostname=HOST, ip=CDN_IP, state=S.ACTIVE, tools=(m.Tool.HTTPX,)),
        m.Target(hostname=ORIGIN, ip=IP, state=S.ACTIVE, tools=(m.Tool.HTTPX,)),
    ]
    manifest = m.build_manifest(
        key_id="orq-1", job_id=str(job), org_id=str(org), scope="exemplo.pt", targets=targets
    )
    token = m.sign(manifest, KEY)
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, 'exemplo.pt', %s) "
            "RETURNING id",
            (org, secrets.token_hex(16)),
        ).fetchone()
        assert dom is not None
        conn.execute(
            "INSERT INTO perimetro.scan_jobs (id, org_id, domain_id, requested_by, status, "
            "manifest_token) VALUES (%s, %s, %s, %s, 'running', %s)",
            (job, org, dom["id"], user, token),
        )
    return Scan(org, job, token)


def _httpx_msg(scan: Scan, front: dict[str, object], origin: dict[str, object]) -> ResultMessage:
    def outcome(host: str, ip: str, row: dict[str, object]) -> OutcomeMessage:
        return OutcomeMessage.model_validate(
            {
                "hostname": host,
                "ip": ip,
                "ran": True,
                "reason": "executado",
                "returncode": 0,
                "stdout_b64": base64.b64encode(json.dumps(row).encode()).decode(),
            }
        )

    return ResultMessage(
        job_id=str(scan.job),
        org_id=str(scan.org),
        tool=m.Tool.HTTPX,
        outcomes=(outcome(HOST, CDN_IP, front), outcome(ORIGIN, IP, origin)),
    )


def test_origin_reachable_without_the_cdn_is_a_p2_on_the_origin(db: Database) -> None:
    scan = _two_hosts(db)
    front = _httpx_row(
        CDN_IP,
        title="Exemplo, Lda",
        body="-1234567",
        cdn=True,
        cdn_name="cloudflare",
        cdn_type="waf",
    )
    origin = _httpx_row(IP, title="Exemplo, Lda", body="-1234567")
    assert process_result(db, KEYRING, MASTER, _httpx_msg(scan, front, origin)).status == "ok"
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT f.rule, f.tier, f.confidence, a.hostname, f.rationale "
            "FROM perimetro.findings f JOIN perimetro.services s ON s.id = f.service_id "
            "JOIN perimetro.assets a ON a.id = s.asset_id WHERE f.rule = 'origem-exposta'"
        ).fetchall()
    assert [(r["tier"], r["confidence"], r["hostname"]) for r in rows] == [
        ("P2", "potencial", ORIGIN)
    ]
    assert "cloudflare" in rows[0]["rationale"][0]


def test_no_origin_finding_without_cdn_or_with_a_different_site(db: Database) -> None:
    scan = _two_hosts(db)
    front = _httpx_row(CDN_IP, title="Exemplo, Lda", body="1")
    origin = _httpx_row(IP, title="Exemplo, Lda", body="1")
    assert process_result(db, KEYRING, MASTER, _httpx_msg(scan, front, origin)).status == "ok"
    scan2 = _two_hosts(db)
    front = _httpx_row(CDN_IP, title="Loja", body="1", header={"cf_ray": "8a1b-LIS"})
    origin = _httpx_row(IP, title="Área de clientes", body="2")
    assert process_result(db, KEYRING, MASTER, _httpx_msg(scan2, front, origin)).status == "ok"
    for s in (scan, scan2):
        sql = "SELECT count(*) FROM perimetro.findings WHERE rule = 'origem-exposta'"
        assert _one(db, s.org, sql) == 0


def test_step_reason_shows_why_no_target_was_touched() -> None:
    """Um passo em que o worker recusou todos os alvos (ex.: DNS rebinding) fica com o
    motivo visível; antes aparecia "ok" sem motivo, como um passo sem achados."""
    target = m.Target(
        hostname="troca.rb.example.com", ip="172.31.250.100", state=S.ACTIVE, tools=(m.Tool.NMAP,)
    )
    refused = OutcomeMessage(
        hostname=target.hostname,
        ip=target.ip,
        ran=False,
        reason="DNS mudou desde o plano (possível rebinding)",
    )
    ran = OutcomeMessage(
        hostname="b.example.com", ip="198.51.100.7", ran=True, reason="", returncode=0
    )
    assert _step_reason([(refused, target)], []) == (
        "nenhum alvo analisado: DNS mudou desde o plano (possível rebinding) (troca.rb.example.com)"
    )
    assert _step_reason([(refused, target), (ran, target)], []) == ""
    failed = ran.model_copy(update={"returncode": 2})
    assert _step_reason([(failed, target)], [failed]) == "código de saída 2 em b.example.com"


def test_end_of_life_software_from_the_banner(db: Database) -> None:
    """nginx 1.18.0 no banner do nmap: achado potencial, com a fonte do catálogo (ADR 0047)."""
    scan = _scan(db, (m.Tool.NMAP,))
    assert _run(db, _msg(scan, m.Tool.NMAP, NMAP)) == "ok"
    with db.tenant(scan.org) as conn:
        row = conn.execute(
            "SELECT tier, confidence, rationale, source_tool FROM perimetro.findings "
            "WHERE rule = 'software-fim-de-vida'"
        ).fetchone()
    assert row is not None
    assert (row["tier"], row["confidence"], row["source_tool"]) == ("P2", "potencial", "nmap")
    why = " ".join(row["rationale"])
    assert "nginx 1.18.0 (ciclo 1.18)" in why and "endoflife.date@" in why
