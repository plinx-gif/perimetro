"""Achados de DNS e email no orquestrador, contra um PostgreSQL real (ADR 0034)."""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import psycopg
import pytest

from perimetro.db.session import Database
from perimetro.reports.csv_export import render_csv
from perimetro.reports.data import load_export
from perimetro.reports.executive import load_executive, render_executive, top_actions
from perimetro.reports.pdf import render_pdf

from .conftest import DbEnv
from .test_dnscheck import FakeDns
from .test_orchestrator_service import Broker, _cfg, _drain, _queued_scan

D = "empresa.pt"
APP = f"app.{D}"
BARE = {(D, "MX"): ("mx.empresa.pt",), (APP, "CNAME"): ("empresa-antiga.azurewebsites.net",)}
FIXED = {
    (D, "TXT"): ("v=spf1 mx -all",),
    (f"_dmarc.{D}", "TXT"): ("v=DMARC1; p=reject; rua=mailto:d@empresa.pt",),
    (D, "MX"): ("mx.empresa.pt",),
    (f"selector1._domainkey.{D}", "TXT"): ("v=DKIM1; p=MIIB",),
    (f"_mta-sts.{D}", "TXT"): ("v=STSv1; id=1",),
    (f"_smtp._tls.{D}", "TXT"): ("v=TLSRPTv1; rua=mailto:t@empresa.pt",),
    (D, "DS"): ("1 13 2 AB",),
    (D, "CAA"): ('0 issue "letsencrypt.org"',),
}


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _dns_findings(db: Database, org: uuid.UUID) -> dict[str, dict[str, object]]:
    with db.tenant(org) as conn:
        rows = conn.execute(
            "SELECT id, rule, tier, status, hostname, service_id, domain_id, source_tool, "
            "rationale FROM perimetro.findings WHERE source_tool = 'dns'"
        ).fetchall()
    return {str(r["rule"]): dict(r) for r in rows}


def _events(db: Database, org: uuid.UUID, job: uuid.UUID) -> dict[str, str]:
    with db.tenant(org) as conn:
        rows = conn.execute(
            "SELECT f.rule, e.kind FROM perimetro.finding_events e "
            "JOIN perimetro.findings f ON f.id = e.finding_id WHERE e.job_id = %s",
            (job,),
        ).fetchall()
    return {str(r["rule"]): str(r["kind"]) for r in rows}


def _rescan(db: Database, org: uuid.UUID, hostnames: list[str]) -> uuid.UUID:
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET status = 'done' WHERE status IN ('queued', 'running')"
        )
        row = conn.execute(
            "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, hostnames) "
            "SELECT org_id, domain_id, requested_by, %s FROM perimetro.scan_jobs "
            "WHERE org_id = %s LIMIT 1 RETURNING id",
            (hostnames, org),
        ).fetchone()
    assert row is not None
    return uuid.UUID(str(row["id"]))


def test_dns_findings_are_recorded_with_the_scan_and_closed_when_fixed(db: Database) -> None:
    dns_ = FakeDns(BARE, nodata={D})
    cfg, challenges = _cfg(dns_lookup=dns_)
    org, job = _queued_scan(db, challenges, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg)

    found = _dns_findings(db, org)
    assert {r: f["tier"] for r, f in found.items()} == {
        "dns-spf-em-falta": "P3",
        "dns-dmarc-em-falta": "P2",
        "dns-dkim-nao-encontrado": "P4",
        "dns-mta-sts-em-falta": "P4",
        "dns-dnssec-inativo": "P4",
        "dns-caa-em-falta": "P4",
        "dns-subdominio-takeover": "P1",
    }
    takeover = found["dns-subdominio-takeover"]
    assert takeover["hostname"] == APP and takeover["service_id"] is None
    assert all(f["domain_id"] is not None for f in found.values())
    assert any("Correção:" in r for r in takeover["rationale"])  # type: ignore[union-attr]
    assert set(_events(db, org, job).values()) == {"novo"}
    with db.tenant(org) as conn:
        audit = conn.execute(
            "SELECT details FROM perimetro.audit_log WHERE action = 'scan.dns'"
        ).fetchone()
    assert audit is not None and audit["details"]["novos"] == 7  # type: ignore[index]

    # O cliente corrige tudo menos o DMARC, que dá timeout neste scan: o DMARC fica
    # aberto (inconclusivo), o resto passa a corrigido.
    cfg2, ch2 = _cfg(dns_lookup=FakeDns(FIXED, error={f"_dmarc.{D}"}))
    ch2.update(challenges)
    job2 = _rescan(db, org, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg2)
    after = _dns_findings(db, org)
    assert after["dns-dmarc-em-falta"]["status"] == "aberto"
    assert {r for r, f in after.items() if f["status"] == "corrigido"} == set(found) - {
        "dns-dmarc-em-falta"
    }
    events = _events(db, org, job2)
    assert set(events.values()) == {"corrigido"} and "dns-dmarc-em-falta" not in events

    # O problema volta: reaberto, no mesmo achado (sem duplicados).
    cfg3, ch3 = _cfg(dns_lookup=FakeDns(BARE, nodata={D}))
    ch3.update(challenges)
    job3 = _rescan(db, org, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg3)
    assert _events(db, org, job3)["dns-subdominio-takeover"] == "reaberto"
    assert len(_dns_findings(db, org)) == len(found)


def test_human_decisions_are_kept(db: Database) -> None:
    cfg, challenges = _cfg(dns_lookup=FakeDns(BARE, nodata={D}))
    org, _ = _queued_scan(db, challenges, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg)
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.findings SET status = 'risco_aceite' WHERE rule = 'dns-caa-em-falta'"
        )
    cfg2, ch2 = _cfg(dns_lookup=FakeDns(FIXED))
    ch2.update(challenges)
    _rescan(db, org, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg2)
    assert _dns_findings(db, org)["dns-caa-em-falta"]["status"] == "risco_aceite"


def test_a_dangling_cname_alone_is_still_checked(db: Database) -> None:
    # app.empresa.pt não resolve (o CNAME aponta para um nome que já não existe): o
    # plano fica sem alvos e o scan falha, mas o takeover tem de aparecer.
    cfg, challenges = _cfg(dns_lookup=FakeDns(BARE, nodata={D}))
    org, job = _queued_scan(db, challenges, [APP])
    _drain(db, Broker(), cfg)
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT status FROM perimetro.scan_jobs WHERE id = %s", (job,)
        ).fetchone()
    assert row is not None and row["status"] == "failed"
    assert _dns_findings(db, org)["dns-subdominio-takeover"]["tier"] == "P1"


def test_a_removed_txt_runs_no_dns_checks(db: Database) -> None:
    dns_ = FakeDns(BARE, nodata={D})
    cfg, challenges = _cfg(txt_ok=False, dns_lookup=dns_)
    org, _ = _queued_scan(db, challenges, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg)
    assert dns_.queries == [] and _dns_findings(db, org) == {}


def test_dns_failure_never_blocks_the_scan(db: Database) -> None:
    class Broken:
        def query(self, name: str, rdtype: str) -> object:
            raise RuntimeError("resolver avariado")

    cfg, challenges = _cfg(dns_lookup=Broken())
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"])
    _drain(db, Broker(), cfg)
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT status FROM perimetro.scan_jobs WHERE id = %s", (job,)
        ).fetchone()
    assert row is not None and row["status"] == "running"
    assert _dns_findings(db, org) == {}


def test_reports_and_exports_include_domain_findings(db: Database) -> None:
    cfg, challenges = _cfg(dns_lookup=FakeDns(BARE, nodata={D}))
    org, _ = _queued_scan(db, challenges, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg)
    with db.tenant(org) as conn:
        export = load_export(conn)
        executive = load_executive(conn)
    takeover = next(r for r in export.rows if r.rule == "dns-subdominio-takeover")
    assert (takeover.hostname, takeover.port, takeover.protocol) == (APP, None, "dns")
    spf = next(r for r in export.rows if r.rule == "dns-spf-em-falta")
    assert spf.hostname == D
    assert b"dns-subdominio-takeover" in render_csv(export)
    assert render_pdf(export).startswith(b"%PDF")
    actions = top_actions(executive.open_findings)
    assert actions[0].tier == "P1" and actions[0].hosts == [APP]
    assert "CNAME" in actions[0].text
    assert render_executive(executive).startswith(b"%PDF")


def test_a_finding_belongs_to_a_service_or_a_domain_never_both(db: Database, db_env: DbEnv) -> None:
    cfg, challenges = _cfg(dns_lookup=FakeDns(BARE, nodata={D}))
    org, _ = _queued_scan(db, challenges, ["www.empresa.pt", APP])
    _drain(db, Broker(), cfg)
    with db.tenant(org) as conn:
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute("UPDATE perimetro.findings SET domain_id = NULL")
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute("UPDATE perimetro.findings SET source_tool = 'outro'")
