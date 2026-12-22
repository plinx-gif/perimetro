"""API: autenticação OIDC, RBAC, IDOR e domínios, contra PostgreSQL real."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from perimetro.api.app import Services, create_app
from perimetro.api.auth import AuthError, TokenVerifier
from perimetro.core.crypto import MasterKey
from perimetro.db.admin import add_member, create_organization
from perimetro.db.session import Database

from .conftest import DbEnv
from .test_reports import _streams

ISSUER = "https://idp.example.pt/realms/perimetro"
AUDIENCE = "perimetro-api"
MASTER = MasterKey("teste-1", secrets.token_bytes(32))

_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_EC = ec.generate_private_key(ec.SECP256R1())
_OTHER_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(private: Any, kid: str, alg: str) -> jwt.PyJWK:
    public = private.public_key()
    if alg == "RS256":
        data = jwt.algorithms.RSAAlgorithm.to_jwk(public, as_dict=True)
    else:
        data = jwt.algorithms.ECAlgorithm.to_jwk(public, as_dict=True)
    data.update({"kid": kid, "alg": alg, "use": "sig"})
    return jwt.PyJWK(data)


class FakeJwks:
    def __init__(self) -> None:
        self.keys = {"rsa-1": _jwk(_RSA, "rsa-1", "RS256"), "ec-1": _jwk(_EC, "ec-1", "ES256")}

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        kid = jwt.get_unverified_header(token).get("kid")
        if kid not in self.keys:
            raise jwt.PyJWKClientError("kid desconhecido")
        return self.keys[kid]


def make_token(
    sub: str,
    /,
    *,
    key: Any = _RSA,
    kid: str = "rsa-1",
    alg: str = "RS256",
    amr: list[str] | None = None,
    claims_override: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": sub,
        "iat": now,
        "exp": now + 300,
        "amr": ["pwd", "mfa"] if amr is None else amr,
        "email": f"{sub}@example.pt",
    }
    for name, value in (claims_override or {}).items():
        if value is None:
            claims.pop(name, None)
        else:
            claims[name] = value
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def verifier() -> TokenVerifier:
    return TokenVerifier(issuer=ISSUER, audience=AUDIENCE, keys=FakeJwks())


# --- Verificador de tokens (sem base de dados) --------------------------------------


def test_valid_rsa_and_ec_tokens() -> None:
    v = verifier()
    assert v.verify(make_token("alice")).subject == "alice"
    assert v.verify(make_token("bob", key=_EC, kid="ec-1", alg="ES256")).subject == "bob"


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.example"},
        {"aud": "outra-api"},
        {"exp": int(time.time()) - 120},
        {"exp": None},
        {"iat": None},
        {"sub": None},
        {"sub": ""},
        {"sub": "x" * 300},
    ],
)
def test_rejects_bad_claims(overrides: dict[str, Any]) -> None:
    with pytest.raises(AuthError):
        verifier().verify(make_token("alice", claims_override=overrides))


def test_rejects_without_mfa() -> None:
    with pytest.raises(AuthError, match="multifator"):
        verifier().verify(make_token("alice", amr=["pwd"]))
    with pytest.raises(AuthError):
        verifier().verify(make_token("alice", claims_override={"amr": "mfa"}))


def test_rejects_wrong_signature_and_unknown_kid() -> None:
    with pytest.raises(AuthError):
        verifier().verify(make_token("alice", key=_OTHER_RSA))
    with pytest.raises(AuthError):
        verifier().verify(make_token("alice", kid="nope"))


def test_rejects_alg_none_and_hmac_confusion() -> None:
    unsigned = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "a", "iat": 1, "exp": 2**31},
        key=None,
        algorithm="none",
        headers={"kid": "rsa-1"},
    )
    with pytest.raises(AuthError):
        verifier().verify(unsigned)
    # HS256 com a chave pública RSA como segredo (ataque clássico de confusão).
    pem = _RSA.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    now = int(time.time())
    header = b64(json.dumps({"alg": "HS256", "kid": "rsa-1", "typ": "JWT"}).encode())
    payload = b64(
        json.dumps(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "a",
                "iat": now,
                "exp": now + 60,
                "amr": ["mfa"],
            }
        ).encode()
    )
    mac = hmac.new(pem, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    forged = f"{header}.{payload}.{b64(mac)}"
    with pytest.raises(AuthError):
        verifier().verify(forged)


def test_rejects_alg_that_does_not_match_key() -> None:
    # Token ES256 que aponta para a chave RSA.
    with pytest.raises(AuthError):
        verifier().verify(make_token("alice", key=_EC, kid="rsa-1", alg="ES256"))


def test_rejects_oversized_and_garbage() -> None:
    v = verifier()
    for token in ("", "a.b.c", "x" * 9000):
        with pytest.raises(AuthError):
            v.verify(token)


def test_verifier_requires_https_issuer() -> None:
    with pytest.raises(ValueError, match="https"):
        TokenVerifier(issuer="http://idp", audience="a", keys=FakeJwks())


# --- API com base de dados ----------------------------------------------------------


class FakeTxt:
    def __init__(self) -> None:
        self.records: dict[str, list[bytes]] = {}

    def __call__(self, name: str) -> list[bytes]:
        return self.records.get(name, [])


@pytest.fixture(scope="module")
def api(db_env: DbEnv) -> Iterator[tuple[TestClient, Database, FakeTxt]]:
    db = Database(db_env.app_dsn, max_size=4)
    db.open()
    txt = FakeTxt()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=txt))
    with TestClient(app) as client:
        yield client, db, txt
    db.close()


def _auth(sub: str, **kw: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_token(sub, **kw)}"}


@pytest.fixture(scope="module")
def world(api: tuple[TestClient, Database, FakeTxt]) -> dict[str, Any]:
    _, db, _ = api
    ids = {
        s: db.resolve_user(ISSUER, s, None) for s in ("admin_a", "analyst_a", "viewer_a", "admin_b")
    }
    org_a = create_organization(db, MASTER, "Empresa A", ids["admin_a"])
    org_b = create_organization(db, MASTER, "Empresa B", ids["admin_b"])
    add_member(db, org_a, ids["analyst_a"], "analyst")
    add_member(db, org_a, ids["viewer_a"], "viewer")
    return {"a": org_a, "b": org_b}


def test_healthz_and_security_headers(api: tuple[TestClient, Database, FakeTxt]) -> None:
    r = api[0].get("/healthz")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_openapi_docs_are_disabled(api: tuple[TestClient, Database, FakeTxt]) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert api[0].get(path).status_code == 404


def test_requires_authentication(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    url = f"/v1/orgs/{world['a']}/domains"
    assert client.get(url).status_code == 401
    assert client.get(url, headers={"Authorization": "Basic YTpi"}).status_code == 401
    assert client.get(url, headers=_auth("admin_a", amr=["pwd"])).status_code == 401
    assert client.get(url, headers=_auth("admin_a", key=_OTHER_RSA)).status_code == 401


def test_domain_lifecycle(api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]) -> None:
    client, _, txt = api
    base = f"/v1/orgs/{world['a']}/domains"
    r = client.post(base, json={"name": "Exemplo-A.PT."}, headers=_auth("admin_a"))
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["name"] == "exemplo-a.pt"
    assert d["status"] == "pending"
    assert d["txt_record_name"] == "_perimetro-verify.exemplo-a.pt"

    verify = f"{base}/{d['id']}/verify"
    r = client.post(verify, headers=_auth("admin_a"))
    assert r.json() == {"id": d["id"], "status": "pending", "result": "missing"}

    txt.records[d["txt_record_name"]] = [b"perimetro-verify=errado"]
    assert client.post(verify, headers=_auth("admin_a")).json()["result"] == "mismatch"

    txt.records[d["txt_record_name"]] = [d["txt_record_value"].encode()]
    r = client.post(verify, headers=_auth("admin_a"))
    assert r.json()["status"] == "verified"

    listed = client.get(base, headers=_auth("viewer_a")).json()
    assert [x["name"] for x in listed] == ["exemplo-a.pt"]


def test_domain_validation_and_duplicates(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    base = f"/v1/orgs/{world['a']}/domains"
    for bad in ("co.uk", "pt", "localhost", "exemplo..pt", "http://x.pt/"):
        assert client.post(base, json={"name": bad}, headers=_auth("admin_a")).status_code == 422
    r = client.post(
        base, json={"name": "x.pt", "org_id": str(world["b"])}, headers=_auth("admin_a")
    )
    assert r.status_code == 422  # campos extra rejeitados (mass assignment)
    assert client.post(base, json={"name": "dup.pt"}, headers=_auth("admin_a")).status_code == 201
    assert client.post(base, json={"name": "dup.pt"}, headers=_auth("admin_a")).status_code == 409


def test_rbac(api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]) -> None:
    client = api[0]
    base = f"/v1/orgs/{world['a']}/domains"
    assert client.get(base, headers=_auth("viewer_a")).status_code == 200
    assert client.get(base, headers=_auth("analyst_a")).status_code == 200
    for sub in ("viewer_a", "analyst_a"):
        r = client.post(base, json={"name": "proibido.pt"}, headers=_auth(sub))
        assert r.status_code == 403
        # Autorização antes da validação: um viewer não aprende nada com nomes inválidos.
        r = client.post(base, json={"name": "co.uk"}, headers=_auth(sub))
        assert r.status_code == 403


def test_idor_other_org_is_404(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    created = client.post(
        f"/v1/orgs/{world['b']}/domains", json={"name": "segredo-b.pt"}, headers=_auth("admin_b")
    ).json()
    # admin de A não é membro de B: 404, igual a uma organização inexistente.
    assert client.get(f"/v1/orgs/{world['b']}/domains", headers=_auth("admin_a")).status_code == 404
    assert (
        client.get(f"/v1/orgs/{uuid.uuid4()}/domains", headers=_auth("admin_a")).status_code == 404
    )
    # domínio de B pedido através da organização A: invisível pela RLS.
    r = client.post(
        f"/v1/orgs/{world['a']}/domains/{created['id']}/verify", headers=_auth("admin_a")
    )
    assert r.status_code == 404
    # e a lista de A nunca contém dados de B.
    names = {
        d["name"]
        for d in client.get(f"/v1/orgs/{world['a']}/domains", headers=_auth("admin_a")).json()
    }
    assert "segredo-b.pt" not in names


def test_unknown_user_gets_404_not_403(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    r = api[0].get(f"/v1/orgs/{world['a']}/findings", headers=_auth("desconhecido"))
    assert r.status_code == 404


def test_invalid_path_ids(api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]) -> None:
    client = api[0]
    assert client.get("/v1/orgs/not-a-uuid/domains", headers=_auth("admin_a")).status_code == 422
    r = client.get(f"/v1/orgs/{world['a']}/findings?limit=100000", headers=_auth("admin_a"))
    assert r.status_code == 422


def test_resolver_error_is_503_and_never_verifies(
    db_env: DbEnv, api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    import dns.exception

    _, db, _ = api

    def broken(_: str) -> list[bytes]:
        raise dns.exception.Timeout

    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=broken))
    with TestClient(app) as client:
        base = f"/v1/orgs/{world['a']}/domains"
        d = client.post(base, json={"name": "lento.pt"}, headers=_auth("admin_a")).json()
        r = client.post(f"{base}/{d['id']}/verify", headers=_auth("admin_a"))
        assert r.status_code == 503
        assert {x["name"]: x["status"] for x in client.get(base, headers=_auth("admin_a")).json()}[
            "lento.pt"
        ] == "pending"


def test_mutations_are_audited(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client, db, _ = api
    client.post(
        f"/v1/orgs/{world['a']}/domains", json={"name": "auditado.pt"}, headers=_auth("admin_a")
    )
    with db.tenant(world["a"]) as conn:
        rows = conn.execute(
            "SELECT action FROM perimetro.audit_log WHERE target = 'auditado.pt'"
        ).fetchall()
    assert [r["action"] for r in rows] == ["domain.create"]


def test_findings_empty_list(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    assert api[0].get(f"/v1/orgs/{world['a']}/findings", headers=_auth("viewer_a")).json() == []


def test_auth_failures_are_logged_without_token(
    api: tuple[TestClient, Database, FakeTxt],
    world: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = make_token("admin_a", amr=["pwd"])
    with caplog.at_level("WARNING", logger="perimetro.security"):
        api[0].get(f"/v1/orgs/{world['a']}/domains", headers={"Authorization": f"Bearer {token}"})
        api[0].get(f"/v1/orgs/{world['b']}/domains", headers=_auth("admin_a"))
        api[0].post(
            f"/v1/orgs/{world['a']}/domains", json={"name": "x.pt"}, headers=_auth("viewer_a")
        )
    messages = [r.getMessage() for r in caplog.records]
    assert "autenticação recusada" in messages
    assert "acesso a organização sem ser membro" in messages
    assert "papel insuficiente" in messages
    assert token not in caplog.text


def test_audit_records_source_ip(db_env: DbEnv, world: dict[str, Any]) -> None:
    db = Database(db_env.app_dsn, max_size=1)
    db.open()
    app = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt()))
    with TestClient(app, client=("203.0.113.7", 40000)) as client:
        r = client.post(
            f"/v1/orgs/{world['a']}/domains", json={"name": "origem.pt"}, headers=_auth("admin_a")
        )
        assert r.status_code == 201
    with db.tenant(world["a"]) as conn:
        row = conn.execute(
            "SELECT host(source_ip) AS ip FROM perimetro.audit_log WHERE target = 'origem.pt'"
        ).fetchone()
    db.close()
    assert row == {"ip": "203.0.113.7"}


def _verified_domain(api: tuple[TestClient, Database, FakeTxt], org: Any, name: str) -> str:
    client, _, txt = api
    base = f"/v1/orgs/{org}/domains"
    d = client.post(base, json={"name": name}, headers=_auth("admin_a")).json()
    txt.records[d["txt_record_name"]] = [d["txt_record_value"].encode()]
    assert client.post(f"{base}/{d['id']}/verify", headers=_auth("admin_a")).json()["status"] == (
        "verified"
    )
    return str(d["id"])


def test_scan_request_lifecycle(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    domain = _verified_domain(api, world["a"], "scan-a.pt")
    url = f"/v1/orgs/{world['a']}/scans"
    body = {"domain_id": domain, "hostnames": ["WWW.Scan-A.pt", "www.scan-a.pt", "loja.scan-a.pt"]}
    # viewer não pede scans; analyst pode.
    assert client.post(url, json=body, headers=_auth("viewer_a")).status_code == 403
    r = client.post(url, json=body, headers=_auth("analyst_a"))
    assert r.status_code == 202, r.text
    scan = r.json()
    assert scan["status"] == "queued"
    assert scan["hostnames"] == ["www.scan-a.pt", "loja.scan-a.pt"]
    # Um só scan ativo por domínio.
    assert client.post(url, json=body, headers=_auth("analyst_a")).status_code == 409
    got = client.get(f"{url}/{scan['id']}", headers=_auth("viewer_a")).json()
    assert got["id"] == scan["id"] and got["steps"] == []
    assert [s["id"] for s in client.get(url, headers=_auth("viewer_a")).json()] == [scan["id"]]


def test_scan_request_is_restricted_to_verified_scope(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    domain = _verified_domain(api, world["a"], "scope-a.pt")
    url = f"/v1/orgs/{world['a']}/scans"
    for hostnames in (["www.outro.pt"], ["scope-a.pt.evil.com"], ["exemplo..pt"], [], ["x"] * 257):
        r = client.post(
            url, json={"domain_id": domain, "hostnames": hostnames}, headers=_auth("analyst_a")
        )
        assert r.status_code == 422, (hostnames, r.text)
    r = client.post(
        f"/v1/orgs/{world['a']}/domains", json={"name": "pendente-a.pt"}, headers=_auth("admin_a")
    )
    pending = r.json()["id"]
    r = client.post(
        url,
        json={"domain_id": pending, "hostnames": ["www.pendente-a.pt"]},
        headers=_auth("analyst_a"),
    )
    assert r.status_code == 409
    r = client.post(
        url,
        json={"domain_id": domain, "hostnames": ["www.scope-a.pt"], "lab": True},
        headers=_auth("analyst_a"),
    )
    assert r.status_code == 422  # campos extra (ex.: pedir modo lab) são recusados


def test_scan_idor_across_orgs(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    domain_a = _verified_domain(api, world["a"], "idor-a.pt")
    # Admin de B tenta pedir um scan na organização A e com um domínio de A na sua org.
    r = client.post(
        f"/v1/orgs/{world['a']}/scans",
        json={"domain_id": domain_a, "hostnames": ["www.idor-a.pt"]},
        headers=_auth("admin_b"),
    )
    assert r.status_code == 404
    r = client.post(
        f"/v1/orgs/{world['b']}/scans",
        json={"domain_id": domain_a, "hostnames": ["www.idor-a.pt"]},
        headers=_auth("admin_b"),
    )
    assert r.status_code == 404
    scans_a = client.get(f"/v1/orgs/{world['a']}/scans", headers=_auth("admin_a")).json()
    for s in scans_a:
        assert (
            client.get(
                f"/v1/orgs/{world['b']}/scans/{s['id']}", headers=_auth("admin_b")
            ).status_code
            == 404
        )


def test_daily_scan_limit(api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]) -> None:
    from perimetro.api.app import MAX_SCANS_PER_DAY

    client, db, _ = api
    with db.tenant(world["a"]) as conn:
        n = conn.execute("SELECT count(*) AS n FROM perimetro.scan_jobs").fetchone()
        dom = conn.execute(
            "SELECT domain_id, requested_by FROM perimetro.scan_jobs LIMIT 1"
        ).fetchone()
        assert n is not None and dom is not None
        for _ in range(MAX_SCANS_PER_DAY - int(n["n"])):
            conn.execute(
                "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
                "VALUES (%s, %s, %s, 'done')",
                (world["a"], dom["domain_id"], dom["requested_by"]),
            )
    domain = _verified_domain(api, world["a"], "limite-a.pt")
    r = client.post(
        f"/v1/orgs/{world['a']}/scans",
        json={"domain_id": domain, "hostnames": ["www.limite-a.pt"]},
        headers=_auth("analyst_a"),
    )
    assert r.status_code == 429


def test_daily_scan_limit_holds_under_concurrency(
    api: tuple[TestClient, Database, FakeTxt],
) -> None:
    """Pedidos em paralelo para domínios diferentes não passam o limite diário.

    Sem serialização, cada pedido contava 19 scans e inseria o seu (contar-e-inserir
    em READ COMMITTED): com N domínios verificados, N pedidos simultâneos davam 19 + N.
    """
    import threading

    from perimetro.api.app import MAX_SCANS_PER_DAY

    client, db, _ = api
    admin = db.resolve_user(ISSUER, "admin_a", None)
    org = create_organization(db, MASTER, "Empresa Corrida", admin)
    domains = [_verified_domain(api, org, f"corrida-{i}.pt") for i in range(8)]
    with db.tenant(org) as conn:
        for _ in range(MAX_SCANS_PER_DAY - 1):
            conn.execute(
                "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
                "VALUES (%s, %s, %s, 'done')",
                (org, domains[0], admin),
            )
    barrier = threading.Barrier(len(domains))
    codes: list[int] = []

    def fire(domain: str, name: str) -> None:
        worker = TestClient(client.app)  # sem lifespan: partilha os serviços já iniciados
        barrier.wait()
        r = worker.post(
            f"/v1/orgs/{org}/scans",
            json={"domain_id": domain, "hostnames": [f"www.{name}"]},
            headers=_auth("admin_a"),
        )
        codes.append(r.status_code)

    threads = [
        threading.Thread(target=fire, args=(d, f"corrida-{i}.pt")) for i, d in enumerate(domains)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [202] + [429] * (len(domains) - 1), codes
    with db.tenant(org) as conn:
        total = conn.execute("SELECT count(*) AS n FROM perimetro.scan_jobs").fetchone()
    assert total is not None and int(total["n"]) == MAX_SCANS_PER_DAY


def test_static_jwks_file(tmp_path: Any) -> None:
    from perimetro.api.auth import StaticJwks

    public = jwt.algorithms.RSAAlgorithm.to_jwk(_RSA.public_key(), as_dict=True)
    public.update({"kid": "rsa-1", "alg": "RS256", "use": "sig"})
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps({"keys": [public]}))
    v = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, keys=StaticJwks(str(path)))
    assert v.verify(make_token("ana")).subject == "ana"
    with pytest.raises(AuthError):
        v.verify(make_token("ana", key=_EC, kid="ec-1", alg="ES256"))  # kid desconhecido
    with pytest.raises(AuthError):
        v.verify(make_token("ana", kid="outro"))


# --- Exportação CSV e PDF ----------------------------------------------------------


def _seed_finding(db: Database, org: Any, host: str, product: str) -> None:
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, %s, %s) RETURNING id",
            (org, host.split(".", 1)[1], "t" * 32),
        ).fetchone()
        asset = conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, %s, '192.0.2.10', 2) RETURNING id",
            (org, dom["id"], host),  # type: ignore[index]
        ).fetchone()
        svc = conn.execute(
            "INSERT INTO perimetro.services (org_id, asset_id, port, protocol, product) "
            "VALUES (%s, %s, 443, 'tcp', %s) RETURNING id",
            (org, asset["id"], product),  # type: ignore[index]
        ).fetchone()
        conn.execute(
            "INSERT INTO perimetro.findings (org_id, service_id, dedup_key, rule, confidence, "
            "tier, score) VALUES (%s, %s, %s, 'git-config', 'validado', 'P1', 95)",
            (org, svc["id"], hashlib.sha256(host.encode()).hexdigest()),  # type: ignore[index]
        )


@pytest.fixture(scope="module")
def export_world(api: tuple[TestClient, Database, FakeTxt]) -> dict[str, Any]:
    _, db, _ = api
    admin_a = db.resolve_user(ISSUER, "admin_a", None)
    admin_b = db.resolve_user(ISSUER, "admin_b", None)
    viewer = db.resolve_user(ISSUER, "viewer_a", None)
    org_a = create_organization(db, MASTER, "Exportadora (A), Lda.", admin_a)
    org_b = create_organization(db, MASTER, "Outra B", admin_b)
    add_member(db, org_a, viewer, "viewer")
    _seed_finding(db, org_a, "www.exporta-a.pt", '=HYPERLINK("http://evil.invalid")')
    _seed_finding(db, org_b, "segredo.exporta-b.pt", "nginx")
    return {"a": org_a, "b": org_b}


def test_csv_export_is_tenant_scoped_and_safe(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client, db, _ = api
    r = client.get(f"/v1/orgs/{export_world['a']}/findings.csv", headers=_auth("viewer_a"))
    assert r.status_code == 200
    assert r.headers["content-type"] == "text/csv; charset=utf-8"
    assert r.headers["content-disposition"].startswith('attachment; filename="perimetro-')
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    body = r.content.decode("utf-8")
    assert "www.exporta-a.pt" in body
    assert "segredo.exporta-b.pt" not in body
    assert "\"'=HYPERLINK" in body
    with db.tenant(export_world["a"]) as conn:
        rows = conn.execute(
            "SELECT action, target FROM perimetro.audit_log WHERE action LIKE 'export.%%'"
        ).fetchall()
    assert rows == [{"action": "export.csv", "target": "1 achados"}]


def test_pdf_report_is_tenant_scoped(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client = api[0]
    r = client.get(f"/v1/orgs/{export_world['a']}/report.pdf", headers=_auth("viewer_a"))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-1.7")
    text = _pdf_text(r.content)
    assert b"www.exporta-a.pt" in text
    assert b"Exportadora \\(A\\), Lda." in text
    assert b"exporta-b" not in text


def _pdf_text(pdf: bytes) -> bytes:
    """Conteúdo de todas as páginas (sem os streams das fontes)."""
    return b"".join(_streams(pdf))


def test_exports_enforce_membership(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client = api[0]
    for path in ("findings.csv", "report.pdf", "report-executivo.pdf", "report-superficie.pdf"):
        url = f"/v1/orgs/{export_world['b']}/{path}"
        assert client.get(url).status_code == 401
        assert client.get(url, headers=_auth("viewer_a")).status_code == 404
        assert client.get(url, headers=_auth("admin_a")).status_code == 404
        own = client.get(url, headers=_auth("admin_b"))
        assert own.status_code == 200
        content = own.content
        if path.endswith(".pdf"):
            content = _pdf_text(content)
        assert b"segredo.exporta-b.pt" in content
        assert b"www.exporta-a.pt" not in content


def test_me_lists_only_own_memberships(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    assert client.get("/v1/me").status_code == 401
    mine = client.get("/v1/me", headers=_auth("viewer_a")).json()
    roles = {(o["id"], o["role"]) for o in mine["organizations"]}
    assert (str(world["a"]), "viewer") in roles
    assert all(o["id"] != str(world["b"]) for o in mine["organizations"])
    other = client.get("/v1/me", headers=_auth("admin_b")).json()
    assert {o["id"] for o in other["organizations"]} >= {str(world["b"])}
    assert all(o["id"] != str(world["a"]) for o in other["organizations"])
    stranger = client.get("/v1/me", headers=_auth("ninguem")).json()
    assert stranger["organizations"] == []


# --- Diferenças entre scans (fase 2) -----------------------------------------------


def test_scan_changes_are_listed_and_tenant_scoped(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client, db, _ = api
    org = export_world["a"]
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT f.id AS finding, a.domain_id, m.user_id FROM perimetro.findings f "
            "JOIN perimetro.services s ON s.id = f.service_id "
            "JOIN perimetro.assets a ON a.id = s.asset_id "
            "JOIN perimetro.memberships m ON m.org_id = f.org_id AND m.role = 'admin' LIMIT 1"
        ).fetchone()
        assert row is not None
        job = conn.execute(
            "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, status) "
            "VALUES (%s, %s, %s, 'done') RETURNING id",
            (org, row["domain_id"], row["user_id"]),
        ).fetchone()
        assert job is not None
        conn.execute(
            "INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind) "
            "VALUES (%s, %s, %s, 'novo')",
            (org, job["id"], row["finding"]),
        )
    url = f"/v1/orgs/{org}/scans/{job['id']}/changes"
    r = client.get(url, headers=_auth("viewer_a"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["novos"], body["corrigidos"], body["reabertos"]) == (1, 0, 0)
    assert body["changes"] == [
        {
            "kind": "novo",
            "finding_id": str(row["finding"]),
            "cve": None,
            "rule": "git-config",
            "tier": "P1",
            "hostname": "www.exporta-a.pt",
            "port": 443,
        }
    ]
    # IDOR: outra organização não vê o scan, nem pela sua org nem pela de A.
    other = export_world["b"]
    assert client.get(url, headers=_auth("admin_b")).status_code == 404
    assert (
        client.get(
            f"/v1/orgs/{other}/scans/{job['id']}/changes", headers=_auth("admin_b")
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/v1/orgs/{org}/scans/{uuid.uuid4()}/changes", headers=_auth("viewer_a")
        ).status_code
        == 404
    )


# --- Agendamentos (fase 2) ---------------------------------------------------------


def test_schedule_api_roles_scope_and_idor(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    client = api[0]
    domain = _verified_domain(api, world["a"], "agenda-a.pt")
    url = f"/v1/orgs/{world['a']}/domains/{domain}/schedule"
    body = {"frequency": "semanal", "hostnames": ["WWW.agenda-a.pt", "www.agenda-a.pt"]}
    assert client.get(url, headers=_auth("viewer_a")).status_code == 404
    assert client.put(url, json=body, headers=_auth("viewer_a")).status_code == 403
    for bad in (
        {"frequency": "horario", "hostnames": ["www.agenda-a.pt"]},
        {"frequency": "diario", "hostnames": ["www.outro.pt"]},
        {"frequency": "diario", "hostnames": []},
        {"frequency": "diario", "hostnames": ["www.agenda-a.pt"], "next_run": "2020-01-01"},
    ):
        assert client.put(url, json=bad, headers=_auth("analyst_a")).status_code == 422, bad
    r = client.put(url, json=body, headers=_auth("analyst_a"))
    assert r.status_code == 200, r.text
    got = r.json()
    assert got["frequency"] == "semanal" and got["hostnames"] == ["www.agenda-a.pt"]
    assert got["enabled"] is True and got["last_run"] is None
    r = client.put(url, json={**body, "enabled": False}, headers=_auth("analyst_a"))
    assert r.json()["id"] == got["id"] and r.json()["enabled"] is False  # um por domínio
    assert client.get(url, headers=_auth("viewer_a")).json()["enabled"] is False
    listed = client.get(f"/v1/orgs/{world['a']}/schedules", headers=_auth("viewer_a")).json()
    assert [x["id"] for x in listed] == [got["id"]]
    assert client.get(f"/v1/orgs/{world['b']}/schedules", headers=_auth("admin_b")).json() == []
    # Outra organização: nem pela sua org nem pela de A.
    assert client.get(url, headers=_auth("admin_b")).status_code == 404
    assert client.put(url, json=body, headers=_auth("admin_b")).status_code == 404
    other = f"/v1/orgs/{world['b']}/domains/{domain}/schedule"
    assert client.put(other, json=body, headers=_auth("admin_b")).status_code == 404
    assert client.delete(other, headers=_auth("admin_b")).status_code == 404
    # Domínio por verificar não pode ser agendado.
    pending = client.post(
        f"/v1/orgs/{world['a']}/domains", json={"name": "agenda-p.pt"}, headers=_auth("admin_a")
    ).json()["id"]
    pending_url = f"/v1/orgs/{world['a']}/domains/{pending}/schedule"
    body_p = {"frequency": "diario", "hostnames": ["www.agenda-p.pt"]}
    assert client.put(pending_url, json=body_p, headers=_auth("analyst_a")).status_code == 409
    assert client.delete(url, headers=_auth("viewer_a")).status_code == 403
    assert client.delete(url, headers=_auth("analyst_a")).status_code == 204
    assert client.get(url, headers=_auth("viewer_a")).status_code == 404


def test_alert_channels_admin_only_secret_once_and_tenant_scoped(
    db_env: DbEnv, world: dict[str, Any]
) -> None:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from perimetro.core.sealed import open_sealed

    key = X25519PrivateKey.generate()
    db = Database(db_env.app_dsn, max_size=2)
    db.open()
    app = create_app(
        Services(
            db=db, verifier=verifier(), txt_lookup=FakeTxt(), alert_public_key=key.public_key()
        )
    )
    a, b = world["a"], world["b"]
    url = f"/v1/orgs/{a}/alerts"
    hook = {
        "kind": "webhook",
        "target": "https://hooks.exemplo.pt/servicos/T0K3N",
        "min_tier": "P3",
    }
    with TestClient(app) as client:
        for who in ("analyst_a", "viewer_a"):
            assert client.post(url, json=hook, headers=_auth(who)).status_code == 403
        assert client.get(url, headers=_auth("viewer_a")).status_code == 403
        assert client.post(url, json=hook, headers=_auth("admin_b")).status_code == 404
        for bad in (
            {**hook, "target": "http://hooks.exemplo.pt/x"},
            {**hook, "target": "https://169.254.169.254/latest"},
            {**hook, "target": "https://hooks.exemplo.pt:8443/x"},
            {**hook, "target": "https://db.internal/x"},
            {**hook, "target": "https://recetor.lab.invalid/x"},  # só em modo lab
            {**hook, "min_tier": "P0"},
            {**hook, "kind": "sms"},
            {**hook, "secret": "escolhido-por-mim"},
            {"kind": "email", "target": "a@b.pt\r\nBcc: x@y.pt"},
            {"kind": "email", "target": "a@localhost"},
        ):
            r = client.post(url, json=bad, headers=_auth("admin_a"))
            assert r.status_code == 422, (bad, r.text)
        r = client.post(url, json=hook, headers=_auth("admin_a"))
        assert r.status_code == 201, r.text
        created = r.json()
        secret = created["segredo"]
        assert len(secret) >= 40
        cid = uuid.UUID(created["id"])
        with db.tenant(a) as conn:
            row = conn.execute(
                "SELECT secret_sealed FROM perimetro.alert_channels WHERE id = %s", (cid,)
            ).fetchone()
            assert row is not None
            assert secret.encode() not in bytes(row["secret_sealed"])
            assert open_sealed(key, cid.bytes, bytes(row["secret_sealed"])) == secret.encode()
            audit_targets = [
                str(x["target"])
                for x in conn.execute(
                    "SELECT target FROM perimetro.audit_log WHERE action = 'alert.create'"
                ).fetchall()
            ]
        assert audit_targets == ["webhook hooks.exemplo.pt"]  # o token do caminho não fica
        email = client.post(
            url, json={"kind": "email", "target": "seg@exemplo.pt"}, headers=_auth("admin_a")
        ).json()
        assert email["segredo"] is None and email["min_tier"] == "P2"
        listed = client.get(url, headers=_auth("admin_a")).json()
        assert [x["id"] for x in listed] == [created["id"], email["id"]]
        assert all("segredo" not in x and "secret_sealed" not in x for x in listed)
        assert listed[0]["last_status"] is None
        assert client.get(f"/v1/orgs/{b}/alerts", headers=_auth("admin_b")).json() == []
        # Limite de 5 por organização.
        for i in range(3):
            body = {"kind": "email", "target": f"c{i}@exemplo.pt"}
            assert client.post(url, json=body, headers=_auth("admin_a")).status_code == 201
        assert client.post(url, json=hook, headers=_auth("admin_a")).status_code == 409
        # Apagar: só admin da própria organização.
        one = f"{url}/{created['id']}"
        assert client.delete(one, headers=_auth("analyst_a")).status_code == 403
        assert client.delete(one, headers=_auth("admin_b")).status_code == 404
        other = f"/v1/orgs/{b}/alerts/{created['id']}"
        assert client.delete(other, headers=_auth("admin_b")).status_code == 404
        assert client.delete(one, headers=_auth("admin_a")).status_code == 204
        assert client.delete(one, headers=_auth("admin_a")).status_code == 404
        for x in client.get(url, headers=_auth("admin_a")).json():
            client.delete(f"{url}/{x['id']}", headers=_auth("admin_a"))
    db.close()


def test_webhooks_need_the_alert_key_and_lab_names_need_lab_mode(
    db_env: DbEnv, world: dict[str, Any]
) -> None:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    db = Database(db_env.app_dsn, max_size=2)
    db.open()
    url = f"/v1/orgs/{world['a']}/alerts"
    hook = {"kind": "webhook", "target": "https://recetor.lab.invalid/x"}
    no_key = create_app(Services(db=db, verifier=verifier(), txt_lookup=FakeTxt(), lab=True))
    with TestClient(no_key) as client:
        assert client.post(url, json=hook, headers=_auth("admin_a")).status_code == 503
    lab = create_app(
        Services(
            db=db,
            verifier=verifier(),
            txt_lookup=FakeTxt(),
            alert_public_key=X25519PrivateKey.generate().public_key(),
            lab=True,
        )
    )
    with TestClient(lab) as client:
        r = client.post(url, json=hook, headers=_auth("admin_a"))
        assert r.status_code == 201, r.text
        assert client.delete(f"{url}/{r.json()['id']}", headers=_auth("admin_a")).status_code == 204
    db.close()


def test_executive_report_is_tenant_scoped_and_audited(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client, db, _ = api
    r = client.get(f"/v1/orgs/{export_world['a']}/report-executivo.pdf", headers=_auth("viewer_a"))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith('attachment; filename="perimetro-executivo-')
    text = _pdf_text(r.content)
    assert b"Bloquear o acesso a /.git" in text
    assert b"www.exporta-a.pt:443" in text
    assert b"exporta-b" not in text
    with db.tenant(export_world["a"]) as conn:
        rows = conn.execute(
            "SELECT target FROM perimetro.audit_log WHERE action = 'export.executivo'"
        ).fetchall()
    assert rows == [{"target": "1 em aberto"}]


def test_surface_report_is_tenant_scoped_and_audited(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client, db, _ = api
    url = f"/v1/orgs/{export_world['a']}/report-superficie.pdf"
    r = client.get(url, headers=_auth("viewer_a"))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith(
        'attachment; filename="perimetro-superficie-'
    )
    text = _pdf_text(r.content)
    assert b"www.exporta-a.pt" in text and b"443/tcp" in text
    assert b"exporta-b" not in text
    with db.tenant(export_world["a"]) as conn:
        rows = conn.execute(
            "SELECT target FROM perimetro.audit_log WHERE action = 'export.superficie'"
        ).fetchall()
    assert rows == [{"target": "1 linhas"}]


def test_findings_expose_the_signals_behind_the_priority(
    api: tuple[TestClient, Database, FakeTxt], export_world: dict[str, Any]
) -> None:
    client, db, _ = api
    org = export_world["a"]
    url = f"/v1/orgs/{org}/findings"
    plain = client.get(url, headers=_auth("viewer_a")).json()[0]
    assert (plain["kev"], plain["epss"], plain["cvss"]) == (False, None, None)
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.findings SET kev_version = '2026.12.01', epss = 0.94300, cvss = 9.8"
        )
    try:
        listed = client.get(url, headers=_auth("viewer_a")).json()[0]
        assert (listed["kev"], listed["epss"], listed["cvss"]) == (True, 0.943, 9.8)
        one = client.get(f"{url}/{listed['id']}", headers=_auth("viewer_a")).json()
        assert (one["kev"], one["epss"], one["cvss"]) == (True, 0.943, 9.8)
        assert (one["tier"], one["score"]) == (plain["tier"], plain["score"])
    finally:
        with db.tenant(org) as conn:
            conn.execute(
                "UPDATE perimetro.findings SET kev_version = NULL, epss = NULL, cvss = NULL"
            )


def test_authentication_comes_before_request_validation(
    api: tuple[TestClient, Database, FakeTxt], world: dict[str, Any]
) -> None:
    # Achado do fuzzing (fase 3.1): pedidos anónimos com corpo inválido recebiam 422,
    # com o detalhe da validação, antes de a sessão ser verificada.
    client = api[0]
    url = f"/v1/orgs/{world['a']}/domains"
    raw = {"content": b"\x00", "headers": {"Content-Type": "application/json"}}
    bad_utf8 = {"content": b"\xff\xfe", "headers": {"Content-Type": "application/json"}}
    for kwargs in (raw, bad_utf8, {"json": {"name": 1, "extra": True}}):
        anon = client.post(url, **kwargs)  # type: ignore[arg-type]
        assert anon.status_code == 401, anon.text
        assert anon.json() == {"detail": "não autenticado"}
        assert anon.headers["www-authenticate"] == "Bearer"
        forged = dict(kwargs)
        forged["headers"] = {**kwargs.get("headers", {}), **_auth("admin_a", key=_OTHER_RSA)}  # type: ignore[dict-item]
        assert client.post(url, **forged).status_code == 401  # type: ignore[arg-type]
    assert client.get(f"/v1/orgs/{world['a']}/findings?limit=0").status_code == 401
    ok = client.post(url, json={"name": 1}, headers=_auth("admin_a"))
    assert ok.status_code == 422
    assert isinstance(ok.json()["detail"], list)
    assert client.get("/v1/orgs/nao-e-uuid/domains", headers=_auth("admin_a")).status_code == 422
