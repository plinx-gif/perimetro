"""Prazos por prioridade (fase 5, passo 5.2, ADR 0039).

O prazo conta desde que o achado abriu (primeira vez visto ou última reabertura) e usa
a prioridade atual. Só achados em aberto têm prazo.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from perimetro.api.app import Services, create_app
from perimetro.db.admin import create_organization
from perimetro.db.session import Database
from perimetro.intel.scoring import TIER_DEADLINE_DAYS

from .conftest import DbEnv
from .test_api import ISSUER, MASTER, FakeTxt, _auth, verifier


@pytest.fixture(scope="module")
def ctx(db_env: DbEnv) -> Iterator[dict[str, Any]]:
    db = Database(db_env.app_dsn, max_size=4)
    db.open()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt()))
    admin = db.resolve_user(ISSUER, "prazo_admin", None)
    org = create_organization(db, MASTER, "Prazos", admin)
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token, status) "
            "VALUES (%s, 'prazos.pt', %s, 'verified') RETURNING id",
            (org, "t" * 32),
        ).fetchone()
        assert dom is not None
        job = conn.execute(
            "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
            "VALUES (%s, %s, %s, 'done') RETURNING id",
            (org, dom["id"], admin),
        ).fetchone()
        assert job is not None
    with TestClient(app) as client:
        yield {"client": client, "db": db, "org": org, "domain": dom["id"], "job": job["id"]}
    db.close()


def _finding(
    ctx: dict[str, Any], name: str, tier: str, age_days: int, status: str = "aberto"
) -> str:
    with ctx["db"].tenant(ctx["org"]) as conn:
        row = conn.execute(
            "INSERT INTO perimetro.findings (org_id, domain_id, hostname, dedup_key, rule, "
            "confidence, tier, score, status, source_tool, first_seen) "
            "VALUES (%s, %s, %s, %s, 'spf-ausente', 'validado', %s, 50, %s, 'dns', "
            "now() - make_interval(days => %s)) RETURNING id",
            (
                ctx["org"],
                ctx["domain"],
                name,
                hashlib.sha256(name.encode()).hexdigest(),
                tier,
                status,
                age_days,
            ),
        ).fetchone()
    assert row is not None
    return str(row["id"])


def _get(ctx: dict[str, Any], finding: str) -> dict[str, Any]:
    r = ctx["client"].get(f"/v1/orgs/{ctx['org']}/findings/{finding}", headers=_auth("prazo_admin"))
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def test_sql_deadlines_match_the_scoring_table(ctx: dict[str, Any]) -> None:
    with ctx["db"].tenant(ctx["org"]) as conn:
        for tier, days in TIER_DEADLINE_DAYS.items():
            row = conn.execute(
                "SELECT extract(day FROM perimetro.tier_deadline(%s)) AS d", (tier,)
            ).fetchone()
            assert row is not None and int(row["d"]) == days, tier


def test_overdue_by_tier(ctx: dict[str, Any]) -> None:
    late = _get(ctx, _finding(ctx, "p1-velho.prazos.pt", "P1", 5))
    assert late["prazo_ultrapassado"] is True and late["prazo"] is not None
    on_time = _get(ctx, _finding(ctx, "p2-recente.prazos.pt", "P2", 5))
    assert on_time["prazo_ultrapassado"] is False
    # 5 dias depois de aberto, o prazo de um P2 (7 dias) acaba daqui a ~2 dias.
    assert on_time["prazo"] > on_time["aberto_desde"]


def test_human_decisions_and_fixed_have_no_deadline(ctx: dict[str, Any]) -> None:
    for status in ("risco_aceite", "falso_positivo", "corrigido"):
        got = _get(ctx, _finding(ctx, f"{status.replace('_', '-')}.prazos.pt", "P1", 30, status))
        assert got["prazo"] is None and got["prazo_ultrapassado"] is False, status


def test_reopening_restarts_the_clock(ctx: dict[str, Any]) -> None:
    finding = _finding(ctx, "reaberto.prazos.pt", "P1", 60, "reaberto")
    assert _get(ctx, finding)["prazo_ultrapassado"] is True
    with ctx["db"].tenant(ctx["org"]) as conn:
        conn.execute(
            "INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind, at) "
            "VALUES (%s, %s, %s, 'reaberto', now() - interval '1 day')",
            (ctx["org"], ctx["job"], finding),
        )
    got = _get(ctx, finding)
    assert got["prazo_ultrapassado"] is False
    assert got["aberto_desde"] > got["first_seen"]


def test_list_has_deadlines_and_names(ctx: dict[str, Any]) -> None:
    rows = ctx["client"].get(f"/v1/orgs/{ctx['org']}/findings", headers=_auth("prazo_admin")).json()
    by_name = {r["hostname"]: r for r in rows}
    assert by_name["p1-velho.prazos.pt"]["prazo_ultrapassado"] is True
    assert by_name["p2-recente.prazos.pt"]["prazo_ultrapassado"] is False
    assert all(r["port"] is None for r in rows)
