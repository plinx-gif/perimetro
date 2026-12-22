"""Ver a prova de um achado sem dar a KEK à API (ADR 0053)."""

from __future__ import annotations

import json
import secrets
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from perimetro.api.app import Services, create_app
from perimetro.core.crypto import CryptoError, MasterKey
from perimetro.core.evidence import MAX_PER_HOUR, readable_fields, seal_context
from perimetro.core.sealed import open_sealed
from perimetro.db.admin import add_member, create_organization
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Database
from perimetro.processor.evidence import answer_pending, serve_evidence

from .conftest import DbEnv
from .test_api import ISSUER, MASTER, FakeTxt, _auth, verifier
from .test_retest import _domain, _service_finding

PROOF = {
    "template": "git-config",
    "nome": "Git Config Disclosure",
    "gravidade": "medium",
    "url": "https://loja.exemplo.pt/.git/config",
    "tags": ["config", "git"],
    "extraido": ["admi… (28 car.)"],
}


@pytest.fixture(scope="module")
def ctx(db_env: DbEnv) -> Iterator[dict[str, Any]]:
    db = Database(db_env.app_dsn, max_size=6)
    db.open()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt(), evidence_wait=0.6))
    ids = {s: db.resolve_user(ISSUER, s, None) for s in ("ev_admin", "ev_analyst", "ev_viewer")}
    other = db.resolve_user(ISSUER, "ev_outro", None)
    org = create_organization(db, MASTER, "Provas A", ids["ev_admin"])
    org_b = create_organization(db, MASTER, "Provas B", other)
    add_member(db, org, ids["ev_analyst"], "analyst")
    add_member(db, org, ids["ev_viewer"], "viewer")
    with TestClient(app) as client:
        yield {"client": client, "db": db, "org": org, "org_b": org_b, "ids": ids, "other": other}
    db.close()


def _finding(ctx: dict[str, Any], org: Any, proof: object | None = PROOF) -> uuid.UUID:
    db, host = ctx["db"], f"h{secrets.token_hex(4)}.pt"
    finding = _service_finding(db, org, _domain(db, org, host), host)
    if proof is not None:
        with db.tenant(org) as conn:
            blob = tenant_cipher(conn, MASTER, org).encrypt(
                "evidence", finding, json.dumps(proof).encode()
            )
            conn.execute(
                "UPDATE perimetro.findings SET evidence_enc = %s WHERE id = %s", (blob, finding)
            )
    return uuid.UUID(str(finding))


@pytest.fixture
def processor(ctx: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr("perimetro.processor.evidence.POLL_SECONDS", 0.02)
    stop = threading.Event()
    thread = threading.Thread(target=serve_evidence, args=(ctx["db"], MASTER, stop))
    thread.start()
    yield
    stop.set()
    thread.join(5)


def _open(ctx: dict[str, Any], org: Any, finding: Any, who: str) -> Any:
    return ctx["client"].post(f"/v1/orgs/{org}/findings/{finding}/evidence", headers=_auth(who))


def _request(ctx: dict[str, Any], org: Any, finding: Any, user: Any) -> Any:
    """Pedido gravado diretamente, como faria uma API comprometida."""
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    request = uuid.uuid4()
    with ctx["db"].tenant(org) as conn:
        conn.execute(
            "INSERT INTO perimetro.evidence_requests (id, org_id, finding_id, requested_by, "
            "recipient) VALUES (%s, %s, %s, %s, %s)",
            (request, org, finding, user, public),
        )
    return request, private


def _row(ctx: dict[str, Any], org: Any, request: Any) -> dict[str, Any]:
    with ctx["db"].tenant(org) as conn:
        row = conn.execute(
            "SELECT status, sealed FROM perimetro.evidence_requests WHERE id = %s", (request,)
        ).fetchone()
    assert row is not None
    return dict(row)


@pytest.mark.usefixtures("processor")
def test_analyst_opens_evidence_and_it_is_audited(ctx: dict[str, Any]) -> None:
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    r = _open(ctx, org, finding, "ev_analyst")
    assert r.status_code == 200, r.text
    fields = {f["nome"]: f["valores"] for f in r.json()["campos"]}
    assert fields["Endereço testado"] == ["https://loja.exemplo.pt/.git/config"]
    assert fields["Extraído (mascarado)"] == ["admi… (28 car.)"]
    with ctx["db"].tenant(org) as conn:
        actions = conn.execute(
            "SELECT action, actor_user_id FROM perimetro.audit_log WHERE target = %s ORDER BY id",
            (str(finding),),
        ).fetchall()
        left = conn.execute(
            "SELECT sealed FROM perimetro.evidence_requests WHERE finding_id = %s", (finding,)
        ).fetchall()
    assert [a["action"] for a in actions] == ["finding.prova_pedida", "finding.prova_aberta"]
    assert {a["actor_user_id"] for a in actions} == {ctx["ids"]["ev_analyst"]}
    assert [x["sealed"] for x in left] == [None]  # o conteúdo não fica na BD


@pytest.mark.usefixtures("processor")
def test_roles_and_isolation(ctx: dict[str, Any]) -> None:
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    url = f"/v1/orgs/{org}/findings/{finding}"
    assert ctx["client"].get(url, headers=_auth("ev_viewer")).json()["tem_prova"] is True
    assert _open(ctx, org, finding, "ev_viewer").status_code == 403
    assert _open(ctx, org, finding, "ev_outro").status_code == 404
    # Na própria organização, com o achado de outra: não existe.
    assert _open(ctx, ctx["org_b"], finding, "ev_outro").status_code == 404
    assert ctx["client"].post(f"{url}/evidence").status_code == 401


def test_without_evidence_or_without_processor(ctx: dict[str, Any]) -> None:
    org = ctx["org"]
    empty = _finding(ctx, org, None)
    url = f"/v1/orgs/{org}/findings/{empty}"
    assert ctx["client"].get(url, headers=_auth("ev_viewer")).json()["tem_prova"] is False
    assert _open(ctx, org, empty, "ev_analyst").status_code == 409
    # Processador parado: 503 ao fim do prazo, nunca um pedido pendurado.
    assert _open(ctx, org, _finding(ctx, org), "ev_analyst").status_code == 503
    answer_pending(ctx["db"], MASTER)


def test_processor_does_not_trust_the_api(ctx: dict[str, Any]) -> None:
    """Um pedido em nome de quem só vê, ou de fora da organização, é recusado e auditado."""
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    requests = [
        _request(ctx, org, finding, user)[0] for user in (ctx["ids"]["ev_viewer"], ctx["other"])
    ]
    assert answer_pending(ctx["db"], MASTER) == 2
    for request in requests:
        assert _row(ctx, org, request) == {"status": "recusada", "sealed": None}
    with ctx["db"].tenant(org) as conn:
        n = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log "
            "WHERE action = 'finding.prova_recusada' AND target = %s",
            (str(finding),),
        ).fetchone()
    assert n is not None and n["n"] == 2


def test_sealed_only_opens_with_the_request_key_and_context(ctx: dict[str, Any]) -> None:
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    request, private = _request(ctx, org, finding, ctx["ids"]["ev_admin"])
    answer_pending(ctx["db"], MASTER)
    sealed = _row(ctx, org, request)["sealed"]
    assert b"git" not in sealed
    context = seal_context(request, org, finding)
    assert json.loads(open_sealed(private, context, sealed)) == PROOF
    with pytest.raises(CryptoError):
        open_sealed(X25519PrivateKey.generate(), context, sealed)
    with pytest.raises(CryptoError):
        open_sealed(private, seal_context(uuid.uuid4(), org, finding), sealed)


def test_app_role_cannot_cross_tenants_backdate_or_delete(ctx: dict[str, Any]) -> None:
    finding = _finding(ctx, ctx["org"])
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        _request(ctx, ctx["org_b"], finding, ctx["other"])
    for statement in (
        "INSERT INTO perimetro.evidence_requests (org_id, finding_id, requested_by, recipient, "
        "created_at) SELECT org_id, id, %(u)s, decode(repeat('00', 32), 'hex'), "
        "now() - interval '2 hours' FROM perimetro.findings WHERE id = %(f)s",
        "DELETE FROM perimetro.evidence_requests WHERE requested_by = %(u)s AND id = %(f)s",
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            ctx["db"].tenant(ctx["org"]) as conn,
        ):
            conn.execute(statement, {"u": ctx["ids"]["ev_admin"], "f": finding})


def test_crypto_failure_answers_at_once(ctx: dict[str, Any]) -> None:
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    request, _ = _request(ctx, org, finding, ctx["ids"]["ev_admin"])
    wrong = MasterKey(MASTER.kek_id, secrets.token_bytes(32))
    answer_pending(ctx["db"], wrong)
    assert _row(ctx, org, request) == {"status": "erro", "sealed": None}


def test_hourly_limit_per_organization(ctx: dict[str, Any]) -> None:
    db = ctx["db"]
    user = db.resolve_user(ISSUER, "ev_limite", None)
    org = create_organization(db, MASTER, "Provas limite", user)
    finding = _finding(ctx, org)
    requests = [_request(ctx, org, finding, user)[0] for _ in range(MAX_PER_HOUR + 1)]
    while answer_pending(db, MASTER):
        pass
    states = [_row(ctx, org, r)["status"] for r in requests]
    assert states == ["pronta"] * MAX_PER_HOUR + ["limite"]


def test_abandoned_answers_and_old_rows_are_erased(ctx: dict[str, Any], db_env: DbEnv) -> None:
    org, finding = ctx["org"], _finding(ctx, ctx["org"])
    recent, _ = _request(ctx, org, finding, ctx["ids"]["ev_admin"])
    old, _ = _request(ctx, org, finding, ctx["ids"]["ev_admin"])
    answer_pending(ctx["db"], MASTER)
    dsn = psycopg.conninfo.make_conninfo(db_env.admin_dsn, dbname=db_env.dbname)
    with psycopg.connect(dsn) as conn:
        for request, age in ((recent, "2 minutes"), (old, "25 hours")):
            conn.execute(
                "UPDATE perimetro.evidence_requests SET created_at = now() - %s::interval "
                "WHERE id = %s",
                (age, request),
            )
    answer_pending(ctx["db"], MASTER)
    assert _row(ctx, org, recent) == {"status": "pronta", "sealed": None}
    with ctx["db"].tenant(org) as conn:
        gone = conn.execute(
            "SELECT 1 FROM perimetro.evidence_requests WHERE id = %s", (old,)
        ).fetchone()
    assert gone is None


def test_hostile_evidence_is_cleaned() -> None:
    fields = readable_fields(
        json.dumps(
            {
                "nome": "a\u202eb\x1b[31mc",
                "url": "x" * 5000,
                "ficheiros": 3,
                "codigo_fonte": True,
                "tags": [str(i) for i in range(100)],
                "desconhecido": "não sai",
            }
        ).encode()
    )
    got = dict(fields)
    assert "\u202e" not in got["Teste"][0] and "\x1b" not in got["Teste"][0]
    assert len(got["Endereço testado"][0]) <= 1024
    assert got["Ficheiros no source map"] == ["3"] and got["Inclui código-fonte"] == ["sim"]
    assert len(got["Etiquetas"]) == 20
    assert "não sai" not in str(fields)
    with pytest.raises(ValueError, match="formato"):
        readable_fields(b"[]")
