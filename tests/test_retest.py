"""Re-testar um achado só (fase 5, passo 5.1, ADR 0038).

O re-teste é um scan normal ao nome do achado. Prova-se aqui: papéis, isolamento entre
organizações, domínio verificado, limite diário e um scan ativo por domínio, nome usado
em achados de serviço e de domínio, e o resultado lido das diferenças do scan.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from perimetro.api.app import Services, create_app
from perimetro.db.admin import add_member, create_organization
from perimetro.db.session import Database

from .conftest import DbEnv
from .test_api import ISSUER, MASTER, FakeTxt, _auth, verifier


@pytest.fixture(scope="module")
def ctx(db_env: DbEnv) -> Iterator[dict[str, Any]]:
    db = Database(db_env.app_dsn, max_size=4)
    db.open()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt()))
    ids = {s: db.resolve_user(ISSUER, s, None) for s in ("rt_admin", "rt_analyst", "rt_viewer")}
    other = db.resolve_user(ISSUER, "rt_outro", None)
    org = create_organization(db, MASTER, "Re-teste A", ids["rt_admin"])
    org_b = create_organization(db, MASTER, "Re-teste B", other)
    add_member(db, org, ids["rt_analyst"], "analyst")
    add_member(db, org, ids["rt_viewer"], "viewer")
    with TestClient(app) as client:
        yield {"client": client, "db": db, "org": org, "org_b": org_b, "admin": ids["rt_admin"]}
    db.close()


def _domain(db: Database, org: Any, name: str, verified: bool = True) -> Any:
    with db.tenant(org) as conn:
        row = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token, status) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (org, name, "t" * 32, "verified" if verified else "pending"),
        ).fetchone()
    assert row is not None
    return row["id"]


def _service_finding(db: Database, org: Any, domain: Any, host: str) -> Any:
    with db.tenant(org) as conn:
        asset = conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, %s, '192.0.2.20', 2) RETURNING id",
            (org, domain, host),
        ).fetchone()
        assert asset is not None
        svc = conn.execute(
            "INSERT INTO perimetro.services (org_id, asset_id, port, protocol) "
            "VALUES (%s, %s, 443, 'tcp') RETURNING id",
            (org, asset["id"]),
        ).fetchone()
        assert svc is not None
        row = conn.execute(
            "INSERT INTO perimetro.findings (org_id, service_id, dedup_key, rule, confidence, "
            "tier, score) VALUES (%s, %s, %s, 'git-config', 'validado', 'P1', 95) RETURNING id",
            (org, svc["id"], hashlib.sha256(host.encode()).hexdigest()),
        ).fetchone()
    assert row is not None
    return row["id"]


def _domain_finding(db: Database, org: Any, domain: Any, rule: str, host: str | None) -> Any:
    with db.tenant(org) as conn:
        row = conn.execute(
            "INSERT INTO perimetro.findings (org_id, domain_id, hostname, dedup_key, rule, "
            "confidence, tier, score, source_tool) "
            "VALUES (%s, %s, %s, %s, %s, 'validado', 'P2', 70, 'dns') RETURNING id",
            (org, domain, host, hashlib.sha256(f"{rule}{host}".encode()).hexdigest(), rule),
        ).fetchone()
    assert row is not None
    return row["id"]


def _finish(db: Database, org: Any, scan: str, status: str = "done") -> None:
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET status = %s, finished_at = now() WHERE id = %s",
            (status, scan),
        )


def _url(org: Any, finding: Any, suffix: str = "") -> str:
    return f"/v1/orgs/{org}/findings/{finding}{suffix}"


def test_retest_lifecycle_and_result(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "reteste-a.pt")
    finding = _service_finding(db, org, domain, "loja.reteste-a.pt")

    got = client.get(_url(org, finding), headers=_auth("rt_viewer")).json()
    assert got["hostname"] == "loja.reteste-a.pt" and got["port"] == 443
    assert got["reteste"] is None

    # Viewer não re-testa; analyst sim. O scan fica limitado ao nome do achado.
    assert client.post(_url(org, finding, "/retest"), headers=_auth("rt_viewer")).status_code == 403
    r = client.post(_url(org, finding, "/retest"), headers=_auth("rt_analyst"))
    assert r.status_code == 202, r.text
    scan = r.json()
    assert scan["hostnames"] == ["loja.reteste-a.pt"]
    assert scan["retest_of"] == str(finding) and scan["status"] == "queued"
    # Um scan ativo por domínio, como qualquer scan.
    assert (
        client.post(_url(org, finding, "/retest"), headers=_auth("rt_analyst")).status_code == 409
    )
    got = client.get(_url(org, finding), headers=_auth("rt_viewer")).json()
    assert got["reteste"] == {"scan_id": scan["id"], "estado": "queued", "resultado": "em_curso"}

    # O scan acabou sem voltar a ver o alvo: inconclusivo, nunca corrigido.
    _finish(db, org, scan["id"])
    got = client.get(_url(org, finding), headers=_auth("rt_viewer")).json()
    assert got["reteste"]["resultado"] == "inconclusivo"

    # Segundo re-teste: o processador viu o achado outra vez.
    scan2 = client.post(_url(org, finding, "/retest"), headers=_auth("rt_analyst")).json()
    with db.tenant(org) as conn:
        conn.execute(
            "INSERT INTO perimetro.finding_observations (org_id, job_id, finding_id) "
            "VALUES (%s, %s, %s)",
            (org, scan2["id"], finding),
        )
    _finish(db, org, scan2["id"])
    got = client.get(_url(org, finding), headers=_auth("rt_viewer")).json()
    assert got["reteste"] == {"scan_id": scan2["id"], "estado": "done", "resultado": "continua"}

    # Terceiro: a ferramenta cobriu o alvo e deu o achado por corrigido.
    scan3 = client.post(_url(org, finding, "/retest"), headers=_auth("rt_admin")).json()
    with db.tenant(org) as conn:
        conn.execute(
            "INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind) "
            "VALUES (%s, %s, %s, 'corrigido')",
            (org, scan3["id"], finding),
        )
    _finish(db, org, scan3["id"])
    got = client.get(_url(org, finding), headers=_auth("rt_viewer")).json()
    assert got["reteste"]["resultado"] == "corrigido"
    listed = client.get(f"/v1/orgs/{org}/findings", headers=_auth("rt_viewer")).json()
    mine = next(f for f in listed if f["id"] == str(finding))
    assert mine["reteste"] == {"scan_id": scan3["id"], "estado": "done", "resultado": "corrigido"}

    # Auditado, com o achado e o nome.
    with db.tenant(org) as conn:
        n = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log WHERE action = 'finding.retest' "
            "AND target = %s",
            (f"{finding} loja.reteste-a.pt",),
        ).fetchone()
    assert n is not None and n["n"] == 3


def test_domain_findings_use_their_name_or_the_domain(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "dns-reteste.pt")
    takeover = _domain_finding(db, org, domain, "takeover-cname", "velho.dns-reteste.pt")
    spf = _domain_finding(db, org, domain, "spf-ausente", None)
    r = client.post(_url(org, takeover, "/retest"), headers=_auth("rt_analyst"))
    assert r.status_code == 202 and r.json()["hostnames"] == ["velho.dns-reteste.pt"]
    _finish(db, org, r.json()["id"])
    r = client.post(_url(org, spf, "/retest"), headers=_auth("rt_analyst"))
    assert r.status_code == 202 and r.json()["hostnames"] == ["dns-reteste.pt"]
    got = client.get(_url(org, spf), headers=_auth("rt_viewer")).json()
    assert got["hostname"] == "dns-reteste.pt" and got["port"] is None


def test_retest_needs_a_verified_domain(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "pendente-reteste.pt", verified=False)
    finding = _service_finding(db, org, domain, "www.pendente-reteste.pt")
    r = client.post(_url(org, finding, "/retest"), headers=_auth("rt_analyst"))
    assert r.status_code == 409


def test_retest_is_tenant_scoped(ctx: dict[str, Any]) -> None:
    client, db, org, org_b = ctx["client"], ctx["db"], ctx["org"], ctx["org_b"]
    domain = _domain(db, org, "idor-reteste.pt")
    finding = _service_finding(db, org, domain, "www.idor-reteste.pt")
    # Quem é de B não vê nem re-testa um achado de A, por nenhuma das organizações.
    for target in (org, org_b):
        assert client.get(_url(target, finding), headers=_auth("rt_outro")).status_code == 404
        r = client.post(_url(target, finding, "/retest"), headers=_auth("rt_outro"))
        assert r.status_code == 404
    assert client.get(_url(org, uuid.uuid4()), headers=_auth("rt_viewer")).status_code == 404


def test_retest_counts_towards_the_daily_limit(ctx: dict[str, Any]) -> None:
    from perimetro.api.app import MAX_SCANS_PER_DAY

    client, db, org_b = ctx["client"], ctx["db"], ctx["org_b"]
    domain = _domain(db, org_b, "limite-reteste.pt")
    finding = _service_finding(db, org_b, domain, "www.limite-reteste.pt")
    other = db.resolve_user(ISSUER, "rt_outro", None)
    with db.tenant(org_b) as conn:
        for _ in range(MAX_SCANS_PER_DAY):
            conn.execute(
                "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
                "VALUES (%s, %s, %s, 'done')",
                (org_b, domain, other),
            )
    r = client.post(_url(org_b, finding, "/retest"), headers=_auth("rt_outro"))
    assert r.status_code == 429


def test_deleting_the_finding_keeps_the_scan(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "apagar-reteste.pt")
    finding = _service_finding(db, org, domain, "www.apagar-reteste.pt")
    scan = client.post(_url(org, finding, "/retest"), headers=_auth("rt_analyst")).json()
    with db.tenant(org) as conn:
        conn.execute("DELETE FROM perimetro.findings WHERE id = %s", (finding,))
    got = client.get(f"/v1/orgs/{org}/scans/{scan['id']}", headers=_auth("rt_viewer")).json()
    assert got["retest_of"] is None and got["hostnames"] == ["www.apagar-reteste.pt"]
