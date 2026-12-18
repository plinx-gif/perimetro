"""Contexto do ativo e decisões com prazo (fase 6, passo 6.2, ADR 0045).

Com PostgreSQL real: a prioridade efetiva sobe e desce com a criticidade do nome (o KEV
nunca desce), qualquer escritor de "tier" passa pelo contexto, as decisões exigem
administrador, justificação e prazo, expiram sozinhas e ficam isoladas por organização.
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient

from perimetro.api.app import Services, create_app
from perimetro.db.admin import add_member, create_organization
from perimetro.db.session import Database
from perimetro.orchestrator.service import expire_decisions

from .conftest import DbEnv
from .test_api import ISSUER, MASTER, FakeTxt, _auth, verifier
from .test_retest import _domain, _domain_finding


@pytest.fixture(scope="module")
def ctx(db_env: DbEnv) -> Iterator[dict[str, Any]]:
    db = Database(db_env.app_dsn, max_size=4)
    db.open()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt()))
    ids = {s: db.resolve_user(ISSUER, s, f"{s}@exemplo.pt") for s in ("ac_admin", "ac_analyst")}
    other = db.resolve_user(ISSUER, "ac_outro", None)
    org = create_organization(db, MASTER, "Contexto A", ids["ac_admin"])
    org_b = create_organization(db, MASTER, "Contexto B", other)
    add_member(db, org, ids["ac_analyst"], "analyst")
    with TestClient(app) as client:
        yield {
            "client": client,
            "db": db,
            "org": org,
            "org_b": org_b,
            "owner_dsn": db_env.owner_dsn,
        }
    db.close()


def _finding(
    db: Database, org: Any, domain: Any, host: str, tier: str, *, kev: bool = False
) -> Any:
    with db.tenant(org) as conn:
        asset = conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, %s, '192.0.2.30', 2) "
            "ON CONFLICT (org_id, hostname, ip) DO UPDATE SET last_seen = now() RETURNING id",
            (org, domain, host),
        ).fetchone()
        assert asset is not None
        svc = conn.execute(
            "INSERT INTO perimetro.services (org_id, asset_id, port, protocol) "
            "VALUES (%s, %s, %s, 'tcp') RETURNING id",
            (org, asset["id"], 1000 + int(uuid.uuid4().int % 50000)),
        ).fetchone()
        assert svc is not None
        row = conn.execute(
            "INSERT INTO perimetro.findings (org_id, service_id, dedup_key, rule, confidence, "
            "tier, score, kev_version, rationale) "
            "VALUES (%s, %s, %s, 'regra', 'validado', %s, 50, %s, '[\"motor\"]') RETURNING id",
            (
                org,
                svc["id"],
                hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
                tier,
                "2026.12.17" if kev else None,
            ),
        ).fetchone()
    assert row is not None
    return row["id"]


def _get(client: TestClient, org: Any, finding: Any) -> dict[str, Any]:
    r = client.get(f"/v1/orgs/{org}/findings/{finding}", headers=_auth("ac_analyst"))
    assert r.status_code == 200, r.text
    data: dict[str, Any] = r.json()
    return data


def _context(client: TestClient, org: Any, host: str, crit: str, who: str = "ac_admin") -> Any:
    return client.put(
        f"/v1/orgs/{org}/assets/context",
        json={"hostname": host, "criticidade": crit, "dono": "  Ana   Silva "},
        headers=_auth(who),
    )


def test_criticality_moves_the_effective_tier(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "contexto-a.pt")
    teste = _finding(db, org, domain, "teste.contexto-a.pt", "P2")
    kev = _finding(db, org, domain, "teste.contexto-a.pt", "P1", kev=True)
    loja = _finding(db, org, domain, "loja.contexto-a.pt", "P3")

    assert _context(client, org, "teste.contexto-a.pt", "baixa", "ac_analyst").status_code == 403
    r = _context(client, org, "Teste.Contexto-A.pt", "baixa")
    assert r.status_code == 200, r.text
    assert r.json()["dono"] == "Ana Silva" and r.json()["criticidade"] == "baixa"
    got = _get(client, org, teste)
    assert (got["tier"], got["tier_base"], got["criticidade"]) == ("P3", "P2", "baixa")
    assert got["dono"] == "Ana Silva"
    with db.tenant(org) as conn:
        why = conn.execute(
            "SELECT rationale FROM perimetro.findings WHERE id = %s", (teste,)
        ).fetchone()
    assert why is not None and why["rationale"][0] == "motor"
    assert "descida de P2 para P3" in why["rationale"][-1]
    # Exploração ativa (KEV) não desce por estar num ativo de teste.
    assert _get(client, org, kev)["tier"] == "P1"

    _context(client, org, "loja.contexto-a.pt", "alta")
    assert _get(client, org, loja)["tier"] == "P2"
    # Voltar a "normal" repõe a prioridade do motor e tira a frase do contexto.
    _context(client, org, "teste.contexto-a.pt", "normal")
    assert _get(client, org, teste)["tier"] == "P2"
    with db.tenant(org) as conn:
        why = conn.execute(
            "SELECT rationale FROM perimetro.findings WHERE id = %s", (teste,)
        ).fetchone()
    assert why is not None and why["rationale"] == ["motor"]


def test_every_writer_goes_through_the_context(ctx: dict[str, Any]) -> None:
    """O processador e o intel escrevem "tier" com a prioridade do motor; o gatilho
    guarda-a em tier_base e aplica o contexto (nenhum escritor precisa de saber dele)."""
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "escritores.pt")
    _context(client, org, "api.escritores.pt", "alta")
    finding = _finding(db, org, domain, "api.escritores.pt", "P4")
    assert _get(client, org, finding)["tier"] == "P3"
    with db.tenant(org) as conn:
        conn.execute("UPDATE perimetro.findings SET tier = 'P3' WHERE id = %s", (finding,))
    got = _get(client, org, finding)
    assert (got["tier"], got["tier_base"]) == ("P2", "P3")
    # Achados de domínio sem nome usam o próprio domínio.
    spf = _domain_finding(db, org, domain, "spf-ausente", None)
    _context(client, org, "escritores.pt", "alta")
    assert _get(client, org, spf)["tier"] == "P1"


def test_context_only_for_the_organization_domains(ctx: dict[str, Any]) -> None:
    client, org = ctx["client"], ctx["org"]
    assert _context(client, org, "www.alheio.pt", "alta").status_code == 422
    assert _context(client, org, "não é um nome", "alta").status_code == 422
    r = client.put(
        f"/v1/orgs/{org}/assets/context",
        json={"hostname": "contexto-a.pt", "criticidade": "máxima"},
        headers=_auth("ac_admin"),
    )
    assert r.status_code == 422
    listed = client.get(f"/v1/orgs/{org}/assets", headers=_auth("ac_analyst")).json()
    names = {a["hostname"]: a for a in listed}
    assert names["loja.contexto-a.pt"]["criticidade"] == "alta"
    assert names["loja.contexto-a.pt"]["achados_abertos"] >= 1


def _decide(client: TestClient, org: Any, finding: Any, body: dict[str, Any], who: str) -> Any:
    return client.post(f"/v1/orgs/{org}/findings/{finding}/decision", json=body, headers=_auth(who))


def test_risk_acceptance_needs_admin_reason_and_deadline(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "aceite.pt")
    finding = _finding(db, org, domain, "www.aceite.pt", "P2")
    soon = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
    ok = {
        "tipo": "risco_aceite",
        "justificacao": "Servidor sai de produção em janeiro.",
        "expira_em": soon,
    }

    assert _decide(client, org, finding, ok, "ac_analyst").status_code == 403
    for bad in (
        {**ok, "expira_em": None},
        {**ok, "justificacao": "curta"},
        {**ok, "expira_em": (datetime.date.today() + datetime.timedelta(days=400)).isoformat()},
        {**ok, "expira_em": datetime.date.today().isoformat()},
        {
            "tipo": "falso_positivo",
            "justificacao": "Versão corrigida pelo fornecedor.",
            "expira_em": soon,
        },
    ):
        assert _decide(client, org, finding, bad, "ac_admin").status_code == 422, bad
    r = _decide(client, org, finding, ok, "ac_admin")
    assert r.status_code == 201, r.text
    got = _get(client, org, finding)
    assert got["status"] == "risco_aceite" and got["prazo"] is None
    assert got["decisao"]["tipo"] == "risco_aceite"
    assert got["decisao"]["decidido_por"] == "ac_admin@example.pt"
    assert got["decisao"]["expira_em"].startswith(soon)
    # Uma decisão em vigor de cada vez.
    assert _decide(client, org, finding, ok, "ac_admin").status_code == 409

    # Revogar: o achado volta a aberto e pode receber outra decisão.
    r = client.delete(f"/v1/orgs/{org}/findings/{finding}/decision", headers=_auth("ac_admin"))
    assert r.status_code == 204
    got = _get(client, org, finding)
    assert got["status"] == "aberto" and got["decisao"] is None
    fp = {"tipo": "falso_positivo", "justificacao": "Banner falso, versão real é a 2.4.62."}
    assert _decide(client, org, finding, fp, "ac_admin").status_code == 201
    assert _get(client, org, finding)["status"] == "falso_positivo"
    with db.tenant(org) as conn:
        actions = [
            r["action"]
            for r in conn.execute(
                "SELECT action FROM perimetro.audit_log WHERE target LIKE %s ORDER BY id",
                (f"{finding}%",),
            ).fetchall()
        ]
    assert actions == [
        "finding.risco_aceite",
        "finding.decisao_revogada",
        "finding.falso_positivo",
    ]


def test_decisions_cannot_be_rewritten(ctx: dict[str, Any]) -> None:
    """A aplicação acrescenta e termina decisões; não as reescreve nem apaga."""
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "imutavel.pt")
    finding = _finding(db, org, domain, "www.imutavel.pt", "P3")
    fp = {"tipo": "falso_positivo", "justificacao": "Confirmado manualmente pela equipa."}
    assert _decide(client, org, finding, fp, "ac_admin").status_code == 201
    for sql in (
        "UPDATE perimetro.finding_decisions SET justification = 'outra coisa qualquer'",
        "DELETE FROM perimetro.finding_decisions",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(org) as conn:
            conn.execute(sql)


def test_expired_acceptance_reopens_the_finding(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "expira.pt")
    finding = _finding(db, org, domain, "www.expira.pt", "P2")
    soon = (datetime.date.today() + datetime.timedelta(days=1)).isoformat()
    body = {
        "tipo": "risco_aceite",
        "justificacao": "Janela de manutenção marcada.",
        "expira_em": soon,
    }
    assert _decide(client, org, finding, body, "ac_admin").status_code == 201
    assert expire_decisions(db) == 0
    # Simula a passagem do prazo (a decisão foi tomada há 2 dias, com prazo de 1).
    with psycopg.connect(ctx["owner_dsn"]) as conn:
        conn.execute("SELECT set_config('app.org_id', %s, true)", (str(org),))
        conn.execute(
            "UPDATE perimetro.finding_decisions SET decided_at = now() - interval '2 days', "
            "expires_at = now() - interval '1 day' WHERE finding_id = %s",
            (finding,),
        )
    assert expire_decisions(db) >= 1
    got = _get(client, org, finding)
    assert got["status"] == "aberto" and got["decisao"] is None
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT ended_reason FROM perimetro.finding_decisions WHERE finding_id = %s",
            (finding,),
        ).fetchone()
        audited = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log "
            "WHERE action = 'finding.aceitacao_expirou' AND target = %s",
            (str(finding),),
        ).fetchone()
    assert row is not None and row["ended_reason"] == "expirou"
    assert audited is not None and audited["n"] == 1


def test_decisions_and_context_are_tenant_scoped(ctx: dict[str, Any]) -> None:
    client, db, org, org_b = ctx["client"], ctx["db"], ctx["org"], ctx["org_b"]
    domain = _domain(db, org, "isolado.pt")
    finding = _finding(db, org, domain, "www.isolado.pt", "P2")
    fp = {"tipo": "falso_positivo", "justificacao": "Tentativa de outra organização."}
    for target in (org, org_b):
        assert _decide(client, target, finding, fp, "ac_outro").status_code == 404
        r = client.delete(
            f"/v1/orgs/{target}/findings/{finding}/decision", headers=_auth("ac_outro")
        )
        assert r.status_code == 404
    assert _context(client, org_b, "www.isolado.pt", "alta", "ac_outro").status_code == 422
    assert _get(client, org, finding)["tier"] == "P2"


def test_csv_carries_context_and_decision(ctx: dict[str, Any]) -> None:
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "folha.pt")
    finding = _finding(db, org, domain, "erp.folha.pt", "P3")
    _context(client, org, "erp.folha.pt", "alta")
    soon = (datetime.date.today() + datetime.timedelta(days=60)).isoformat()
    body = {
        "tipo": "risco_aceite",
        "justificacao": '=HYPERLINK("x") migração em curso',
        "expira_em": soon,
    }
    assert _decide(client, org, finding, body, "ac_admin").status_code == 201
    r = client.get(f"/v1/orgs/{org}/findings.csv", headers=_auth("ac_analyst"))
    assert r.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig")), delimiter=";"))
    row = next(x for x in rows if x["host"] == "erp.folha.pt")
    assert (row["criticidade"], row["dono"], row["estado"]) == ("alta", "Ana Silva", "risco_aceite")
    assert row["prioridade"] == "P2"
    # A justificação é texto livre: nunca chega ao Excel como fórmula.
    assert row["justificacao"].startswith("'=HYPERLINK")
    assert row["aceite_ate"].startswith(soon)


def test_detail_carries_the_fix(ctx: dict[str, Any]) -> None:
    """O detalhe do achado traz a correção pronta, já com os nomes (ADR 0046)."""
    client, db, org = ctx["client"], ctx["db"], ctx["org"]
    domain = _domain(db, org, "correcao.pt")
    spf = _domain_finding(db, org, domain, "dns-spf-em-falta", None)
    got = _get(client, org, spf)
    assert got["correcao"]["titulo"] == "Publicar um registo SPF em correcao.pt"
    (dns_recipe,) = got["correcao"]["receitas"]
    assert dns_recipe["plataforma"] == "dns" and dns_recipe["comando"] is False
    assert 'correcao.pt. 3600 IN TXT "v=spf1 -all"' in dns_recipe["texto"]
    other = _finding(db, org, domain, "www.correcao.pt", "P3")  # regra sem receita
    assert _get(client, org, other)["correcao"] is None
