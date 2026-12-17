"""KEV e EPSS na BD, reavaliação diária e alertas sem scan (ADR 0033), contra um
PostgreSQL real."""

from __future__ import annotations

import gzip
import json
import ssl
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta

import psycopg
import pytest

from perimetro.core import manifest as m
from perimetro.core.errors import FeedValidationError
from perimetro.db.safety import assert_safe
from perimetro.db.session import Database
from perimetro.intel import service as intel_svc
from perimetro.intel.reevaluate import reevaluate_org
from perimetro.intel.store import DbIntel, load_kev
from perimetro.notifier import service as notifier
from perimetro.processor.process import process_result

from .conftest import DbEnv
from .test_alert_service import Sent, _cfg, _channel
from .test_processor import FORTIGATE, KEYRING, MASTER, NUCLEI, Scan, _msg, _scan

TODAY = datetime.now(UTC).date()


def kev_doc(version: str, entries: list[tuple[str, str, str, date, bool]]) -> bytes:
    return json.dumps(
        {
            "catalogVersion": version,
            "dateReleased": f"{version}T00:00:00Z",
            "count": len(entries),
            "vulnerabilities": [
                {
                    "cveID": cve,
                    "vendorProject": vendor,
                    "product": product,
                    "dateAdded": added.isoformat(),
                    "knownRansomwareCampaignUse": "Known" if rw else "Unknown",
                }
                for cve, vendor, product, added, rw in entries
            ],
        }
    ).encode()


BASE = [
    ("CVE-2024-21762", "Fortinet", "FortiOS", date(2024, 2, 9), True),
    ("CVE-2023-0001", "Microsoft", "Exchange Server", date(2023, 3, 1), False),
]
# Mais uma entrada de hoje: a CVE do template do nuclei e um FortiOS novo.
NEW = [
    *BASE,
    ("CVE-2021-41773", "Apache", "HTTP Server", TODAY, False),
    ("CVE-2026-24858", "Fortinet", "Multiple Products", TODAY, False),
]
EPSS = (
    b"#model_version:v2025.03.14,score_date:2026-12-16T12:55:00Z\n"
    b"cve,epss,percentile\nCVE-2021-41773,0.94432,0.99\nCVE-2024-21762,0.9,0.99\n"
)


@pytest.fixture(scope="module")
def app(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


@pytest.fixture(scope="module")
def intel(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.intel_dsn, max_size=2)
    database.open()
    yield database
    # Os feeds são globais: não deixar nada para os módulos seguintes.
    with database.identity() as conn:
        conn.execute("DELETE FROM perimetro_intel.kev")
        conn.execute("DELETE FROM perimetro_intel.epss")
        conn.execute("DELETE FROM perimetro_intel.feeds")
    database.close()


def test_intel_role_is_safe_and_only_it_writes_the_feeds(db_env: DbEnv, intel: Database) -> None:
    with psycopg.connect(db_env.intel_dsn) as conn:
        assert_safe(conn)
    with psycopg.connect(db_env.app_dsn) as conn:
        conn.execute("SELECT count(*) FROM perimetro_intel.kev")  # a aplicação lê
        for sql in (
            "INSERT INTO perimetro_intel.kev (cve, date_added) VALUES ('CVE-2026-0001', now())",
            "DELETE FROM perimetro_intel.epss",
            "UPDATE perimetro_intel.feeds SET version = 'x'",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)
            conn.rollback()
    with (
        psycopg.connect(db_env.bff_dsn) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute("SELECT 1 FROM perimetro_intel.kev")


def test_intel_role_cannot_change_human_decisions(db_env: DbEnv, intel: Database) -> None:
    with (
        psycopg.connect(db_env.intel_dsn) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute("UPDATE perimetro.findings SET status = 'corrigido'")
    with (
        psycopg.connect(db_env.intel_dsn) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute("SELECT * FROM perimetro.tenant_keys")


def test_import_kev_validates_and_keeps_previous_on_failure(intel: Database, app: Database) -> None:
    assert intel_svc.import_kev(intel, kev_doc("2026.12.10", BASE), "teste") == 2
    with pytest.raises(FeedValidationError, match="antiga"):
        intel_svc.import_kev(intel, kev_doc("2026.11.01", BASE), "teste")
    with pytest.raises(FeedValidationError):
        intel_svc.import_kev(intel, b'{"catalogVersion": "x"}', "teste")
    with app.identity() as conn:
        version, kev = load_kev(conn)
    assert version == "2026.12.10" and {k.cve for k in kev} == {"CVE-2024-21762", "CVE-2023-0001"}
    fortios = next(k for k in kev if k.cve == "CVE-2024-21762")
    assert (fortios.vendor, fortios.product, fortios.ransomware) == ("Fortinet", "FortiOS", True)


def test_import_epss_plain_and_gzip(intel: Database, app: Database) -> None:
    assert intel_svc.import_epss(intel, gzip.compress(EPSS), "teste") == 2
    lookup = DbIntel(app.identity).lookup("CVE-2021-41773")
    assert lookup is not None and lookup.epss == pytest.approx(0.94432)
    assert lookup.epss_date == date(2026, 12, 16) and not lookup.in_kev
    old = EPSS.replace(b"2026-12-16", b"2026-01-01")
    with pytest.raises(FeedValidationError, match="antigo"):
        intel_svc.import_epss(intel, old, "teste")


def test_db_intel_caches_kev_until_the_version_changes(intel: Database, app: Database) -> None:
    clock = [0.0]
    source = DbIntel(app.identity, clock=lambda: clock[0])
    version, kev = source.kev_snapshot()
    assert version == "2026.12.10" and len(kev) == 2
    extra = ("CVE-2025-0001", "F5", "BIG-IP", date(2025, 1, 1), False)
    intel_svc.import_kev(intel, kev_doc("2026.12.11", [*BASE, extra]), "teste")
    clock[0] += 1
    assert source.kev_snapshot() == (version, kev)  # dentro da janela: memória
    clock[0] += 120
    version, kev = source.kev_snapshot()
    assert version == "2026.12.11" and len(kev) == 3
    lookup = source.lookup("CVE-2024-21762")
    assert lookup is not None and lookup.in_kev and lookup.kev_version == "2026.12.11"
    assert lookup.kev_ransomware and lookup.kev_date_added == "2024-02-09"


def _org_scan_with_findings(app: Database) -> Scan:
    """Scan com nuclei (CVE-2021-41773 ainda fora do KEV) e nmap a ver um FortiGate,
    processado sem feeds (como antes da v1.2)."""
    scan = _scan(app, (m.Tool.NMAP, m.Tool.NUCLEI))
    for tool, out in ((m.Tool.NMAP, FORTIGATE), (m.Tool.NUCLEI, NUCLEI)):
        assert process_result(app, KEYRING, MASTER, _msg(scan, tool, out)).status == "ok"
    return scan


def _findings(app: Database, org: uuid.UUID) -> dict[str, dict[str, object]]:
    with app.tenant(org) as conn:
        rows = conn.execute(
            "SELECT id, rule, cve, tier, status, kev_version, epss, confidence, rationale "
            "FROM perimetro.findings"
        ).fetchall()
    return {str(r["cve"] or r["rule"]): dict(r) for r in rows}


def test_reevaluation_promotes_to_p1_and_alerts_once(intel: Database, app: Database) -> None:
    scan = _org_scan_with_findings(app)
    channel = _channel(app, scan, "webhook", "https://hooks.exemplo.pt/a", "P1")
    before = _findings(app, scan.org)
    assert (before["CVE-2021-41773"]["tier"], before["CVE-2021-41773"]["kev_version"]) == (
        "P3",
        None,
    )
    assert "produto_borda_kev" not in before  # sem feeds não havia nada a cruzar

    intel_svc.import_kev(intel, kev_doc("2026.12.17", NEW), "teste")
    with intel.identity() as conn:
        version, kev = load_kev(conn)
    with intel.tenant(scan.org) as conn:
        out = reevaluate_org(conn, scan.org, version, kev, TODAY)
    assert out.events == 2 and out.created == 1 and out.alerts == 1

    after = _findings(app, scan.org)
    cve = after["CVE-2021-41773"]
    assert (cve["tier"], cve["kev_version"]) == ("P1", "2026.12.17")
    assert cve["epss"] is not None
    product = after["produto_borda_kev"]
    assert (product["tier"], product["confidence"]) == ("P1", "potencial")
    assert "CVE-2026-24858" in " ".join(product["rationale"])  # type: ignore[arg-type]

    with app.tenant(scan.org) as conn:
        deliveries = conn.execute(
            "SELECT channel_id, job_id, intel_version FROM perimetro.alert_deliveries"
        ).fetchall()
    assert deliveries == [{"channel_id": channel, "job_id": None, "intel_version": "2026.12.17"}]

    # Repetir a reavaliação não duplica achados, eventos nem alertas.
    with intel.tenant(scan.org) as conn:
        again = reevaluate_org(conn, scan.org, version, kev, TODAY)
    assert (again.events, again.created, again.alerts) == (0, 0, 0)

    # O alerta lista os dois achados e não leva provas.
    sent = Sent()
    with app.identity() as conn:
        due = conn.execute(
            "SELECT delivery_id, org_id FROM perimetro.due_deliveries(10)"
        ).fetchall()
    mine = [r for r in due if r["org_id"] == scan.org]
    assert len(mine) == 1
    status = notifier.process_one(app, _cfg(sent), mine[0]["delivery_id"], scan.org)
    assert status == "enviado"
    payload = json.loads(sent.webhooks[0][2])
    assert payload["tipo"] == "perimetro.kev.atualizacao" and payload["kev"] == "2026.12.17"
    assert {(i["cve"], i["regra"]) for i in payload["achados"]} == {
        ("CVE-2021-41773", "CVE-2021-41773"),
        (None, "produto_borda_kev"),
    }
    assert "admin:" not in json.dumps(payload)
    subject, text = notifier.email_text(payload)
    assert "P1" in subject and "CVE-2026-24858" in text


def test_reevaluation_respects_human_decisions(intel: Database, app: Database) -> None:
    scan = _org_scan_with_findings(app)
    with intel.identity() as conn:
        version, kev = load_kev(conn)
    with intel.tenant(scan.org) as conn:
        reevaluate_org(conn, scan.org, version, kev, TODAY)  # cria o achado do produto
    with app.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.findings SET status = 'risco_aceite', tier = 'P4'")
    # Uma versão nova do KEV não mexe em decisões de pessoas nem gera alertas.
    with intel.tenant(scan.org) as conn:
        out = reevaluate_org(conn, scan.org, "2026.12.30", kev, TODAY)
    assert (out.events, out.created, out.alerts) == (0, 0, 0)
    after = _findings(app, scan.org).values()
    assert {(f["status"], f["tier"]) for f in after} == {("risco_aceite", "P4")}


def test_old_services_are_not_reevaluated(intel: Database, app: Database) -> None:
    scan = _scan(app, (m.Tool.NMAP,))
    assert process_result(app, KEYRING, MASTER, _msg(scan, m.Tool.NMAP, FORTIGATE)).status == "ok"
    with app.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.services SET last_seen = now() - interval '45 days'")
    with intel.identity() as conn:
        version, kev = load_kev(conn)
    with intel.tenant(scan.org) as conn:
        out = reevaluate_org(conn, scan.org, version, kev, TODAY)
    assert out.created == 0


def test_reevaluate_all_and_run_once(intel: Database, app: Database) -> None:
    scan = _org_scan_with_findings(app)
    feeds = {
        "https://kev.exemplo.pt/k.json": kev_doc("2026.12.18", NEW),
        "https://epss.exemplo.pt/e.gz": b"lixo",
    }
    out = intel_svc.run_once(
        intel,
        feeds.__getitem__,
        intel_svc.Sources("https://kev.exemplo.pt/k.json", "https://epss.exemplo.pt/e.gz"),
    )
    # O EPSS inválido não impediu o KEV nem a reavaliação.
    assert out.created >= 1
    assert _findings(app, scan.org)["produto_borda_kev"]["tier"] == "P1"
    with intel.identity() as conn:
        version, _ = load_kev(conn)
    assert version == "2026.12.18"


def test_intel_events_are_isolated_between_tenants(intel: Database, app: Database) -> None:
    a = _org_scan_with_findings(app)
    b = _scan(app, (m.Tool.NMAP,))
    with intel.identity() as conn:
        version, kev = load_kev(conn)
    with intel.tenant(a.org) as conn:
        reevaluate_org(conn, a.org, version, kev, TODAY + timedelta(days=0))
    with app.tenant(b.org) as conn:
        assert conn.execute("SELECT count(*) AS n FROM perimetro.intel_events").fetchone() == {
            "n": 0
        }
        assert conn.execute("SELECT count(*) AS n FROM perimetro.findings").fetchone() == {"n": 0}


def test_intel_delivery_without_findings_is_retried_not_sent(app: Database) -> None:
    """Uma entrega de uma versão sem eventos (não devia existir) não envia nada vazio."""
    scan = _scan(app, (m.Tool.NMAP,))
    channel = _channel(app, scan, "email", "seg@exemplo.pt", "P1")
    with app.tenant(scan.org) as conn:
        row = conn.execute(
            "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, intel_version) "
            "VALUES (%s, %s, 'vazio') RETURNING id",
            (scan.org, channel),
        ).fetchone()
        assert row is not None
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute(
                "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, job_id, "
                "intel_version) VALUES (%s, %s, %s, 'x')",
                (scan.org, channel, scan.job),
            )
    sent = Sent()
    assert notifier.process_one(app, _cfg(sent), row["id"], scan.org) == "pendente"
    assert sent.emails == []


def test_fetch_refuses_internal_destinations() -> None:
    from perimetro.intel.fetch import fetch

    tls = ssl.create_default_context()
    for url, answer in (
        ("https://kev.exemplo.pt/x.json", "10.0.0.5"),
        ("https://kev.exemplo.pt/x.json", "169.254.169.254"),
        ("http://kev.exemplo.pt/x.json", "81.92.200.10"),
        ("https://127.0.0.1/x.json", "127.0.0.1"),
    ):
        with pytest.raises(FeedValidationError, match="recusada"):
            fetch(url, tls=tls, resolve=lambda _n, a=answer: [a])
