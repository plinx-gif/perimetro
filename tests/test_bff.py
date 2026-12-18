"""BFF: login OIDC com PKCE, cookies, CSRF, sessões cifradas, renovação e proxy."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from perimetro.api.auth import TokenVerifier
from perimetro.bff.app import (
    LOGIN_COOKIE,
    SESSION_COOKIE,
    BffServices,
    BffSettings,
    create_bff,
)
from perimetro.bff.oidc import (
    LoginRequest,
    OidcClient,
    OidcError,
    OidcSettings,
    ProviderMetadata,
    discover,
)
from perimetro.bff.ratelimit import DEFAULT_LIMITS, RateLimits
from perimetro.bff.sessions import (
    SessionStore,
    UnsafeBffDatabaseError,
    derive_keys,
)

from .conftest import DbEnv

ISSUER = "https://idp.teste.invalid/realms/perimetro"
ORIGIN = "https://perimetro.teste.invalid"
CLIENT_ID = "perimetro-painel"
CLIENT_SECRET = "segredo-do-cliente-de-teste-123"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


class StaticKeys:
    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_KEY.public_key()))
        jwk.update({"kid": "k1", "alg": "RS256"})
        return jwt.PyJWK(jwk)


@dataclass
class FakeIdp:
    """IdP mínimo: valida autenticação do cliente, redirect_uri e PKCE; emite tokens.
    Usa o relógio real (o do BFF é simulado à parte, para testar expirações dele)."""

    clock: Any = time.time
    refresh_delay: float = 0.0
    codes: dict[str, dict[str, Any]] = field(default_factory=dict)
    refresh_tokens: dict[str, str] = field(default_factory=dict)
    token_calls: list[dict[str, str]] = field(default_factory=list)
    id_token_overrides: dict[str, Any] = field(default_factory=dict)
    sign_with: Any = None
    expires_in: int = 300

    def authorize(self, url: str, subject: str = "utilizador-1") -> str:
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert q["response_type"] == "code" and q["client_id"] == CLIENT_ID
        assert q["code_challenge_method"] == "S256"
        assert q["redirect_uri"] == f"{ORIGIN}/auth/callback"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {**q, "sub": subject}
        return f"/auth/callback?code={code}&state={q['state']}"

    def _token(self, sub: str, nonce: str | None, aud: str) -> str:
        now = int(self.clock())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "sub": sub,
            "aud": aud,
            "iat": now,
            "exp": now + self.expires_in,
            "amr": ["pwd", "mfa"],
            "jti": secrets.token_hex(8),
        }
        if nonce is not None:
            claims["nonce"] = nonce
        if aud == CLIENT_ID:
            claims.update(self.id_token_overrides)
        return jwt.encode(claims, self.sign_with or _KEY, algorithm="RS256", headers={"kid": "k1"})

    def handler(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0911
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                    "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                    "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
                    "end_session_endpoint": f"{ISSUER}/protocol/openid-connect/logout",
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        assert request.url.path.endswith("/token")
        expected = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        if request.headers.get("authorization") != f"Basic {expected}":
            return httpx.Response(401, json={"error": "invalid_client"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.token_calls.append(form)
        if form["grant_type"] == "authorization_code":
            entry = self.codes.pop(form.get("code", ""), None)  # código de uso único
            if entry is None or form.get("redirect_uri") != entry["redirect_uri"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge = (
                base64.urlsafe_b64encode(
                    hashlib.sha256(form.get("code_verifier", "").encode()).digest()
                )
                .rstrip(b"=")
                .decode()
            )
            if challenge != entry["code_challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            sub, nonce = entry["sub"], entry["nonce"]
        elif form["grant_type"] == "refresh_token":
            time.sleep(self.refresh_delay)
            sub = self.refresh_tokens.pop(form.get("refresh_token", ""), "")
            if not sub:
                return httpx.Response(400, json={"error": "invalid_grant"})
            nonce = None
        else:
            return httpx.Response(400, json={"error": "unsupported_grant_type"})
        refresh = secrets.token_urlsafe(24)
        self.refresh_tokens[refresh] = sub
        return httpx.Response(
            200,
            json={
                "access_token": self._token(sub, None, "perimetro-api"),
                "token_type": "Bearer",
                "expires_in": self.expires_in,
                "refresh_token": refresh,
                "id_token": self._token(sub, nonce, CLIENT_ID),
            },
        )


@dataclass
class FakeApi:
    calls: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.path.endswith(".csv"):
            return httpx.Response(
                200,
                content=b"a;b\r\n",
                headers={
                    "content-type": "text/csv; charset=utf-8",
                    "content-disposition": 'attachment; filename="x.csv"',
                    "set-cookie": "evil=1",
                    "x-internal": "nao-passar",
                },
            )
        return httpx.Response(200, json={"ok": True, "path": request.url.path})


@dataclass
class Env:
    client: TestClient
    idp: FakeIdp
    api: FakeApi
    clock: Clock
    store: SessionStore
    db_env: DbEnv


@pytest.fixture
def env(db_env: DbEnv, request: pytest.FixtureRequest) -> Iterator[Env]:
    """BFF de teste; ``indirect`` em ``env`` muda os limites de pedidos."""
    clock = Clock()
    limits = RateLimits.from_spec(getattr(request, "param", DEFAULT_LIMITS), clock=clock)
    idp = FakeIdp()
    api = FakeApi()
    idp_http = httpx.Client(transport=httpx.MockTransport(idp.handler))
    metadata = discover(idp_http, ISSUER)
    oidc = OidcClient(
        OidcSettings(
            issuer=ISSUER,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            redirect_uri=f"{ORIGIN}/auth/callback",
            post_logout_redirect_uri=f"{ORIGIN}/",
        ),
        metadata,
        idp_http,
        TokenVerifier(issuer=ISSUER, audience=CLIENT_ID, keys=StaticKeys()),
    )
    session_key, login_key = derive_keys(secrets.token_bytes(32))
    store = SessionStore(db_env.bff_dsn, session_key, max_size=2)
    store.open()
    app = create_bff(
        BffServices(
            settings=BffSettings(public_origin=ORIGIN, api_base_url="http://api:8000"),
            oidc=oidc,
            sessions=store,
            login_key=login_key,
            api=httpx.Client(transport=httpx.MockTransport(api.handler)),
            clock=clock,
            limits=limits,
        )
    )
    with TestClient(app, base_url=ORIGIN) as client:
        yield Env(client, idp, api, clock, store, db_env)
    store.close()


def _cookie_header(response: httpx.Response, name: str) -> str:
    headers = [h for h in response.headers.get_list("set-cookie") if h.startswith(f"{name}=")]
    assert len(headers) == 1, headers
    return headers[0]


def login(env: Env, subject: str = "utilizador-1") -> httpx.Response:
    start = env.client.get("/auth/login", follow_redirects=False)
    assert start.status_code == 303
    callback = env.idp.authorize(start.headers["location"], subject)
    return env.client.get(callback, follow_redirects=False)


SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}
UNSAFE_OK = {**SAME_ORIGIN, "Origin": ORIGIN, "X-Perimetro-Csrf": "1"}


# --- Login --------------------------------------------------------------------------


def test_login_redirects_with_pkce_and_sets_lax_login_cookie(env: Env) -> None:
    r = env.client.get("/auth/login", follow_redirects=False)
    assert r.status_code == 303
    location = urlsplit(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}".startswith(ISSUER)
    q = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert q["code_challenge_method"] == "S256"
    assert len(q["code_challenge"]) == 43
    assert len(q["state"]) >= 43 and len(q["nonce"]) >= 43
    assert q["scope"] == "openid email"
    cookie = _cookie_header(r, LOGIN_COOKIE).lower()
    for flag in ("httponly", "secure", "samesite=lax", "path=/", "max-age=600"):
        assert flag in cookie
    assert "domain=" not in cookie
    # Cada login gera valores novos.
    again = env.client.get("/auth/login", follow_redirects=False)
    assert again.headers["location"] != r.headers["location"]


def test_full_login_creates_strict_session_cookie(env: Env) -> None:
    r = login(env)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = _cookie_header(r, SESSION_COOKIE).lower()
    for flag in ("httponly", "secure", "samesite=strict", "path=/", "max-age=28800"):
        assert flag in cookie
    assert "domain=" not in cookie
    assert "max-age=0" in _cookie_header(r, LOGIN_COOKIE).lower()
    status = env.client.get("/auth/session", headers=SAME_ORIGIN).json()
    assert status == {"autenticado": True}


def _failed(r: httpx.Response) -> bool:
    return (
        r.status_code == 303
        and r.headers["location"] == "/?erro=login"
        and not any(h.startswith(SESSION_COOKIE) for h in r.headers.get_list("set-cookie"))
    )


def test_callback_rejects_wrong_state(env: Env) -> None:
    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    forged = callback.split("&state=")[0] + "&state=" + secrets.token_urlsafe(32)
    assert _failed(env.client.get(forged, follow_redirects=False))


def test_callback_without_login_cookie_is_rejected(env: Env) -> None:
    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    env.client.cookies.clear()
    assert _failed(env.client.get(callback, follow_redirects=False))


def test_callback_cannot_be_replayed(env: Env) -> None:
    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    login_cookie = env.client.cookies.get(LOGIN_COOKIE)
    assert env.client.get(callback, follow_redirects=False).headers["location"] == "/"
    env.client.cookies.clear()
    env.client.cookies.set(LOGIN_COOKIE, login_cookie or "")
    # O cookie de login ainda é válido, mas o código já foi usado (IdP recusa).
    assert _failed(env.client.get(callback, follow_redirects=False))


def test_expired_or_tampered_login_cookie(env: Env) -> None:
    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    env.clock.now += 601
    assert _failed(env.client.get(callback, follow_redirects=False))

    env.clock.now -= 601
    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    raw = env.client.cookies.get(LOGIN_COOKIE) or ""
    flipped = raw[:-2] + ("00" if raw[-2:] != "00" else "11")
    env.client.cookies.set(LOGIN_COOKIE, flipped)
    assert _failed(env.client.get(callback, follow_redirects=False))
    env.client.cookies.set(LOGIN_COOKIE, "nao-hex")
    assert _failed(env.client.get(callback, follow_redirects=False))


def test_idp_error_and_wrong_pkce(env: Env) -> None:
    env.client.get("/auth/login", follow_redirects=False)
    assert _failed(env.client.get("/auth/callback?error=access_denied", follow_redirects=False))

    start = env.client.get("/auth/login", follow_redirects=False)
    callback = env.idp.authorize(start.headers["location"])
    code = parse_qs(urlsplit(callback).query)["code"][0]
    env.idp.codes[code]["code_challenge"] = "A" * 43  # verifier deixa de coincidir
    assert _failed(env.client.get(callback, follow_redirects=False))


@pytest.mark.parametrize(
    "override",
    [
        {"nonce": "outro-nonce"},
        {"aud": "outro-cliente"},
        {"iss": "https://outro.invalid"},
        {"exp": 1},
        {"azp": "outro-cliente"},
    ],
)
def test_id_token_claims_are_enforced(env: Env, override: dict[str, Any]) -> None:
    env.idp.id_token_overrides = override
    assert _failed(login(env))


def test_login_without_second_factor_asks_to_log_in_again(env: Env) -> None:
    """OTP configurado durante o login (Keycloak): o token sai sem "mfa" no amr. Sem
    sessão, e o painel recebe ?erro=mfa para mandar entrar outra vez (ADR 0044)."""
    env.idp.id_token_overrides = {"amr": ["pwd"]}
    r = login(env)
    assert r.status_code == 303 and r.headers["location"] == "/?erro=mfa"
    assert not any(h.startswith(SESSION_COOKIE) for h in r.headers.get_list("set-cookie"))
    plain = parse_qs(
        urlsplit(env.client.get("/auth/login", follow_redirects=False).headers["location"]).query
    )
    assert "prompt" not in plain
    again = env.client.get("/auth/login?novamente=1", follow_redirects=False)
    assert parse_qs(urlsplit(again.headers["location"]).query)["prompt"] == ["login"]


def test_id_token_with_wrong_signature_is_rejected(env: Env) -> None:
    env.idp.sign_with = _OTHER_KEY
    assert _failed(login(env))


def test_new_login_replaces_previous_session(env: Env) -> None:
    login(env)
    old = env.client.cookies.get(SESSION_COOKIE)
    login(env)
    new = env.client.cookies.get(SESSION_COOKIE)
    assert old and new and old != new
    assert env.store.load(old) is None
    assert env.store.load(new) is not None


# --- Proxy e CSRF -------------------------------------------------------------------


def test_proxy_adds_bearer_and_filters_headers(env: Env) -> None:
    login(env)
    r = env.client.get("/api/v1/me", headers={**SAME_ORIGIN, "Cookie-Extra": "x"})
    assert r.status_code == 200 and r.json()["path"] == "/v1/me"
    sent = env.api.calls[-1]
    assert sent.headers["authorization"].startswith("Bearer ey")
    assert "cookie" not in sent.headers
    assert "cookie-extra" not in sent.headers
    csv = env.client.get("/api/v1/orgs/abc/findings.csv?limit=5", headers=SAME_ORIGIN)
    assert csv.headers["content-disposition"] == 'attachment; filename="x.csv"'
    assert "set-cookie" not in csv.headers and "x-internal" not in csv.headers
    assert env.api.calls[-1].url.query == b"limit=5"
    assert csv.headers["cache-control"] == "no-store, no-cache, must-revalidate"
    assert "frame-ancestors 'none'" in csv.headers["content-security-policy"]


def test_proxy_requires_session(env: Env) -> None:
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401
    env.client.cookies.set(SESSION_COOKIE, "x" * 43)
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401
    env.client.cookies.set(SESSION_COOKIE, "formato-invalido!")
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401
    assert env.api.calls == []


@pytest.mark.parametrize(
    "headers",
    [
        {"Sec-Fetch-Site": "same-origin"},  # sem Origin nem cabeçalho anti-CSRF
        {"Sec-Fetch-Site": "same-origin", "Origin": ORIGIN},
        {"Sec-Fetch-Site": "same-origin", "X-Perimetro-Csrf": "1"},
        {"Origin": "https://evil.invalid", "X-Perimetro-Csrf": "1"},
        {"Origin": ORIGIN + ".evil.invalid", "X-Perimetro-Csrf": "1"},
        {"Origin": "null", "X-Perimetro-Csrf": "1"},
        {"Sec-Fetch-Site": "cross-site", "Origin": ORIGIN, "X-Perimetro-Csrf": "1"},
        {"Sec-Fetch-Site": "same-site", "Origin": ORIGIN, "X-Perimetro-Csrf": "1"},
    ],
)
def test_unsafe_methods_require_csrf_defences(env: Env, headers: dict[str, str]) -> None:
    login(env)
    r = env.client.post("/api/v1/orgs/abc/scans", json={"x": 1}, headers=headers)
    assert r.status_code == 403
    assert env.api.calls == []


def test_unsafe_method_with_defences_is_forwarded(env: Env) -> None:
    login(env)
    r = env.client.post("/api/v1/orgs/abc/scans", json={"x": 1}, headers=UNSAFE_OK)
    assert r.status_code == 200
    sent = env.api.calls[-1]
    assert sent.method == "POST" and json.loads(sent.content) == {"x": 1}
    assert sent.headers["content-type"] == "application/json"


def test_cross_site_reads_are_refused(env: Env) -> None:
    login(env)
    for site in ("cross-site", "same-site"):
        r = env.client.get("/api/v1/me", headers={"Sec-Fetch-Site": site})
        assert r.status_code == 403
    assert env.api.calls == []


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/%2e%2e/admin",
        "/api/v1/.hidden",
        "/api/healthz",
        "/api/v2/x",
        "/api/v1//me",
        "/api/v1/me%2f..%2fadmin",
        "/api/v1/me%00",
        "/api/" + "v1/" + "/".join(["a"] * 9),
    ],
)
def test_proxy_only_forwards_v1_paths(env: Env, path: str) -> None:
    login(env)
    assert env.client.get(path, headers=SAME_ORIGIN).status_code == 404
    assert env.api.calls == []


def test_request_body_limit(env: Env) -> None:
    login(env)
    big = b"{" + b" " * (64 * 1024) + b"}"
    r = env.client.post(
        "/api/v1/orgs/abc/scans",
        content=big,
        headers={**UNSAFE_OK, "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert env.api.calls == []


# --- Sessões ------------------------------------------------------------------------


def test_refresh_happens_once_and_uses_new_token(env: Env) -> None:
    login(env)
    env.client.get("/api/v1/me", headers=SAME_ORIGIN)
    first = env.api.calls[-1].headers["authorization"]
    calls = len(env.idp.token_calls)
    env.clock.now += 290  # dentro da margem de 60 s antes de expirar
    env.client.get("/api/v1/me", headers=SAME_ORIGIN)
    env.client.get("/api/v1/me", headers=SAME_ORIGIN)
    assert [c["grant_type"] for c in env.idp.token_calls[calls:]] == ["refresh_token"]
    assert env.api.calls[-1].headers["authorization"] != first


def test_concurrent_requests_refresh_only_once(env: Env) -> None:
    import threading

    login(env)
    cookie = env.client.cookies.get(SESSION_COOKIE) or ""
    env.clock.now += 290
    env.idp.refresh_delay = 0.5
    calls = len(env.idp.token_calls)
    results: list[int] = []

    def call() -> None:
        with TestClient(env.client.app, base_url=ORIGIN) as other:
            other.cookies.set(SESSION_COOKIE, cookie)
            results.append(other.get("/api/v1/me", headers=SAME_ORIGIN).status_code)

    threads = [threading.Thread(target=call) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # O refresh token é de uso único: um segundo refresh mataria a sessão.
    assert results == [200, 200, 200]
    assert [c["grant_type"] for c in env.idp.token_calls[calls:]] == ["refresh_token"]


def test_failed_refresh_ends_session(env: Env) -> None:
    login(env)
    env.idp.refresh_tokens.clear()
    env.clock.now += 400
    r = env.client.get("/api/v1/me", headers=SAME_ORIGIN)
    assert r.status_code == 401
    assert "max-age=0" in _cookie_header(r, SESSION_COOKIE).lower()
    assert env.store.load(env.client.cookies.get(SESSION_COOKIE)) is None


def _bff_sql(env: Env, query: str, *params: Any) -> list[tuple[Any, ...]]:
    with psycopg.connect(env.db_env.bff_dsn) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else []


def test_idle_and_absolute_expiry(env: Env) -> None:
    login(env)
    _bff_sql(env, "UPDATE perimetro_bff.sessions SET last_seen = now() - interval '31 minutes'")
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401

    login(env)
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 200
    _bff_sql(
        env,
        "UPDATE perimetro_bff.sessions SET created_at = now() - interval '9 hours', "
        "expires_at = now() - interval '1 hour'",
    )
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401
    assert env.store.purge_expired() >= 1


def test_session_storage_is_hashed_and_encrypted(env: Env) -> None:
    login(env)
    session_id = env.client.cookies.get(SESSION_COOKIE) or ""
    rows = _bff_sql(env, "SELECT id_hash, payload FROM perimetro_bff.sessions")
    assert len(rows) == 1
    id_hash, payload = bytes(rows[0][0]), bytes(rows[0][1])
    assert id_hash == hashlib.sha256(session_id.encode()).digest()
    assert session_id.encode() not in payload
    assert b"eyJ" not in payload and b"access_token" not in payload


def test_swapped_payload_fails_and_is_deleted(env: Env) -> None:
    login(env, "a")
    a = env.client.cookies.get(SESSION_COOKIE) or ""
    env.client.cookies.clear()
    login(env, "b")
    b = env.client.cookies.get(SESSION_COOKIE) or ""
    ha = hashlib.sha256(a.encode()).digest()
    hb = hashlib.sha256(b.encode()).digest()
    _bff_sql(
        env,
        "UPDATE perimetro_bff.sessions SET payload = "
        "(SELECT payload FROM perimetro_bff.sessions WHERE id_hash = %s) WHERE id_hash = %s",
        hb,
        ha,
    )
    assert env.store.load(a) is None
    assert _bff_sql(env, "SELECT 1 FROM perimetro_bff.sessions WHERE id_hash = %s", ha) == []
    assert env.store.load(b) is not None


def test_logout_requires_csrf_and_ends_session(env: Env) -> None:
    login(env)
    assert env.client.post("/auth/logout", headers=SAME_ORIGIN).status_code == 403
    session_id = env.client.cookies.get(SESSION_COOKIE)
    r = env.client.post("/auth/logout", headers=UNSAFE_OK)
    assert r.status_code == 200
    url = urlsplit(r.json()["logout_url"])
    q = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert q["post_logout_redirect_uri"] == f"{ORIGIN}/"
    assert q["id_token_hint"].startswith("ey")
    assert "max-age=0" in _cookie_header(r, SESSION_COOKIE).lower()
    assert env.store.load(session_id) is None
    env.client.cookies.set(SESSION_COOKIE, session_id or "")
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 401


def test_session_store_refuses_tenant_role(db_env: DbEnv) -> None:
    store = SessionStore(db_env.app_dsn, secrets.token_bytes(32), max_size=1)
    with pytest.raises(UnsafeBffDatabaseError):
        store.open()
    store.close()


# --- Descoberta e cliente OIDC ------------------------------------------------------


def _meta(**over: Any) -> dict[str, Any]:
    base = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/auth",
        "token_endpoint": f"{ISSUER}/token",
        "jwks_uri": f"{ISSUER}/certs",
        "code_challenge_methods_supported": ["S256"],
    }
    base.update(over)
    return base


@pytest.mark.parametrize(
    "data",
    [
        _meta(issuer="https://outro.invalid/realms/perimetro"),
        _meta(token_endpoint="http://idp.teste.invalid/token"),
        _meta(jwks_uri="https://user:pw@idp.teste.invalid/certs"),
        _meta(code_challenge_methods_supported=["plain"]),
        _meta(authorization_endpoint=None),
    ],
)
def test_discovery_rejects_bad_metadata(data: dict[str, Any]) -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=data)))
    with pytest.raises(OidcError):
        discover(http, ISSUER)


def test_discovery_does_not_follow_redirects() -> None:
    http = httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(302, headers={"location": "https://evil.invalid/"})
        )
    )
    with pytest.raises(OidcError):
        discover(http, ISSUER)


@pytest.mark.parametrize(
    "response",
    [
        {"access_token": "a", "token_type": "mac", "expires_in": 60},
        {"access_token": "", "token_type": "Bearer"},
        {"access_token": "a", "token_type": "Bearer", "expires_in": True},
        {"access_token": "a", "token_type": "Bearer", "expires_in": 10**9},
        {"access_token": "a", "token_type": "Bearer", "refresh_token": 5},
        {"access_token": "a" * 9000, "token_type": "Bearer"},
    ],
)
def test_token_response_validation(response: dict[str, Any]) -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=response)))
    client = OidcClient(
        OidcSettings(ISSUER, CLIENT_ID, CLIENT_SECRET, f"{ORIGIN}/auth/callback", f"{ORIGIN}/"),
        ProviderMetadata(f"{ISSUER}/auth", f"{ISSUER}/token", f"{ISSUER}/certs", None),
        http,
        TokenVerifier(issuer=ISSUER, audience=CLIENT_ID, keys=StaticKeys()),
    )
    with pytest.raises(OidcError):
        client.exchange_code("codigo", LoginRequest.new())


def test_pkce_values() -> None:
    req = LoginRequest.new()
    assert 43 <= len(req.code_verifier) <= 128
    expected = base64.urlsafe_b64encode(hashlib.sha256(req.code_verifier.encode()).digest())
    assert req.code_challenge == expected.rstrip(b"=").decode()


def test_settings_validate_origin() -> None:
    for bad in ("http://perimetro.invalid", "https://perimetro.invalid/", "https://a b"):
        with pytest.raises(ValueError, match="origem"):
            BffSettings(public_origin=bad, api_base_url="http://api:8000")


# --- Limite de pedidos --------------------------------------------------------------

TIGHT = "ip=1000:1000,auth=1:4,session=1:3"


@pytest.mark.parametrize("env", [TIGHT], indirect=True)
def test_auth_burst_gets_429_with_retry_after(env: Env, caplog: pytest.LogCaptureFixture) -> None:
    codes = [env.client.get("/auth/login", follow_redirects=False) for _ in range(6)]
    assert [r.status_code for r in codes] == [303] * 4 + [429] * 2
    assert codes[4].json() == {"detail": "demasiados pedidos"}
    assert codes[4].headers["retry-after"] == "1"
    assert "set-cookie" not in codes[4].headers  # a recusa não cria estado de login
    warnings = [r for r in caplog.records if r.getMessage() == "limite de pedidos atingido"]
    assert len(warnings) == 1  # uma linha por chave e por minuto, não uma por pedido
    assert getattr(warnings[0], "ambito", None) == "auth"
    env.clock.now += 1.0
    assert env.client.get("/auth/login", follow_redirects=False).status_code == 303


@pytest.mark.parametrize("env", [TIGHT], indirect=True)
def test_callback_shares_the_auth_bucket(env: Env) -> None:
    for _ in range(4):
        env.client.get("/auth/callback?code=x&state=y", follow_redirects=False)
    assert env.client.get("/auth/login", follow_redirects=False).status_code == 429
    # As outras rotas de /auth não entram no balde apertado.
    assert env.client.get("/auth/session", headers=SAME_ORIGIN).status_code == 200

    # Variantes do caminho que chegam à mesma rota contam no mesmo balde.
    env.clock.now += 100
    for path in ("/auth/%6cogin", "/auth/./login", "/auth/login/", "/auth/callback/"):
        env.client.get(path, follow_redirects=False)
    assert env.client.get("/auth/login", follow_redirects=False).status_code == 429


@pytest.mark.parametrize("env", [TIGHT], indirect=True)
def test_session_limit_applies_to_api_per_session(env: Env) -> None:
    env.clock.now += 10  # o login gasta dois pedidos do balde auth
    assert login(env).status_code == 303
    codes = [env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    # Outra sessão tem balde próprio (mesmo IP: o limite por IP é largo).
    env.client.cookies.clear()
    env.clock.now += 10
    assert login(env, "utilizador-2").status_code == 303
    assert env.client.get("/api/v1/me", headers=SAME_ORIGIN).status_code == 200


@pytest.mark.parametrize("env", ["ip=1:2,auth=1:30,session=10:100"], indirect=True)
def test_ip_limit_ignores_forwarded_for_and_spares_healthz(env: Env) -> None:
    for i in range(2):
        env.client.get(
            "/auth/session", headers={**SAME_ORIGIN, "X-Forwarded-For": f"203.0.113.{i}"}
        )
    blocked = env.client.get("/auth/session", headers={**SAME_ORIGIN, "X-Forwarded-For": "1.2.3.4"})
    assert blocked.status_code == 429
    assert env.client.get("/healthz").status_code == 200
