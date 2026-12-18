"""BFF (backend for frontend) do painel: login OIDC, sessão por cookie e proxy da API.

O browser nunca vê tokens: guarda só um cookie de sessão opaco
(``__Host-perimetro_sessao``: HttpOnly, Secure, SameSite=Strict, Path=/, sem Domain).
O BFF junta o token de acesso a cada pedido que encaminha para a API (ADR 0013).

Defesas contra CSRF, em camadas:

1. cookie SameSite=Strict (o browser não o envia em pedidos de outros sites);
2. ``Sec-Fetch-Site`` tem de ser ``same-origin`` (ou ausente, em clientes antigos);
3. em métodos que alteram estado, ``Origin`` tem de ser a origem pública do painel e
   o cabeçalho ``X-Perimetro-Csrf: 1`` tem de estar presente (um formulário de outro
   site não o consegue enviar; um ``fetch`` de outra origem exige preflight CORS, que
   o BFF não autoriza).
"""

from __future__ import annotations

import hmac
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from perimetro.bff.oidc import LoginRequest, MfaMissingError, OidcClient, OidcError
from perimetro.bff.ratelimit import Decision, RateLimits, session_key
from perimetro.bff.sessions import SessionData, SessionStore, seal, unseal

SESSION_COOKIE = "__Host-perimetro_sessao"
LOGIN_COOKIE = "__Host-perimetro_login"
LOGIN_TTL = 600
SESSION_MAX_AGE = 8 * 3600
REFRESH_MARGIN = 60
MAX_BODY = 64 * 1024
MAX_UPSTREAM_BODY = 32 * 1024 * 1024
MAX_QUERY = 2048
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_API_PATH_RE = re.compile(r"^v1(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}){1,8}$")
_PASSTHROUGH_HEADERS = ("content-type", "content-disposition")

security_log = logging.getLogger("perimetro.security")
log = logging.getLogger("perimetro.bff")


@dataclass(frozen=True, slots=True)
class BffSettings:
    public_origin: str  # https://perimetro.exemplo.pt (sem barra final)
    api_base_url: str  # http://api:8000 (rede core)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"https://[a-z0-9.-]+(?::\d{1,5})?", self.public_origin):
            raise ValueError("origem pública inválida (https://anfitrião[:porta])")


@dataclass(frozen=True, slots=True)
class BffServices:
    settings: BffSettings
    oidc: OidcClient
    sessions: SessionStore
    login_key: bytes
    api: httpx.Client
    clock: Callable[[], float] = time.time
    limits: RateLimits | None = None  # None: limites por omissão (ratelimit.DEFAULT_LIMITS)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "desconhecido"


def _set_cookie(response: Response, name: str, value: str, max_age: int, samesite: str) -> None:
    response.set_cookie(
        name,
        value,
        max_age=max_age,
        path="/",
        secure=True,
        httponly=True,
        samesite=samesite,  # type: ignore[arg-type]
    )


def _clear_cookie(response: Response, name: str, samesite: str) -> None:
    _set_cookie(response, name, "", 0, samesite)


def _deny(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


def create_bff(services: BffServices) -> FastAPI:  # noqa: PLR0915 - registo das rotas
    app = FastAPI(title="Perímetro BFF", docs_url=None, redoc_url=None, openapi_url=None)
    settings = services.settings
    limits = services.limits or RateLimits.from_spec()

    def limited(request: Request, scope: str, decision: Decision) -> JSONResponse:
        if decision.log:  # uma linha por chave e por minuto, não uma por pedido
            security_log.warning(
                "limite de pedidos atingido",
                extra={"ip": _client_ip(request), "ambito": scope},
            )
        response = _deny(429, "demasiados pedidos")
        response.headers["Retry-After"] = str(decision.retry_after)
        return response

    @app.middleware("http")
    async def rate_limit(request: Request, call_next: Callable[..., Any]) -> Any:
        path = request.url.path
        if path == "/healthz":
            return await call_next(request)
        ip = _client_ip(request)
        checks = [("ip", limits.ip, ip)]
        # O Starlette já descodifica %xx e resolve "/./"; a barra final só dá um 307
        # barato, mas também conta no balde apertado.
        if path.rstrip("/") in ("/auth/login", "/auth/callback"):
            checks.append(("auth", limits.auth, ip))
        cookie = request.cookies.get(SESSION_COOKIE)
        if path.startswith("/api/") and cookie:
            checks.append(("session", limits.session, session_key(cookie)))
        for scope, buckets, key in checks:
            decision = buckets.hit(key)
            if not decision.allowed:
                return limited(request, scope, decision)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[..., Any]) -> Any:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
        return response

    def csrf_problem(request: Request) -> str | None:
        site = request.headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            return "sec-fetch-site"
        if request.method in _UNSAFE_METHODS:
            if request.headers.get("origin") != settings.public_origin:
                return "origin"
            if request.headers.get("x-perimetro-csrf") != "1":
                return "cabeçalho anti-CSRF em falta"
        return None

    def reject_csrf(request: Request, reason: str) -> JSONResponse:
        security_log.warning(
            "pedido recusado por CSRF",
            extra={"ip": _client_ip(request), "motivo": reason, "metodo": request.method},
        )
        return _deny(403, "pedido recusado")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # --- Login, callback, sessão e logout -------------------------------------------

    @app.get("/auth/login")
    def login(request: Request) -> Response:
        # ?novamente=1: o login anterior não trouxe o segundo fator (MfaMissingError).
        again = request.query_params.get("novamente") == "1"
        request_ = LoginRequest.new()
        payload = json.dumps(
            {
                "s": request_.state,
                "n": request_.nonce,
                "v": request_.code_verifier,
                "exp": services.clock() + LOGIN_TTL,
            }
        ).encode()
        token = seal(services.login_key, b"login", payload).hex()
        response = RedirectResponse(
            services.oidc.authorization_url(request_, reauthenticate=again), status_code=303
        )
        # Lax: o regresso do IdP é uma navegação de outro site; Strict perdia o cookie.
        _set_cookie(response, LOGIN_COOKIE, token, LOGIN_TTL, "lax")
        return response

    def read_login_cookie(request: Request) -> LoginRequest | None:
        raw = request.cookies.get(LOGIN_COOKIE, "")
        if not raw or len(raw) > 2048 or not re.fullmatch(r"[0-9a-f]+", raw):
            return None
        data = unseal(services.login_key, b"login", bytes.fromhex(raw))
        if data is None:
            return None
        try:
            values = json.loads(data)
            if float(values["exp"]) < services.clock():
                return None
            return LoginRequest(
                state=str(values["s"]), nonce=str(values["n"]), code_verifier=str(values["v"])
            )
        except (KeyError, TypeError, ValueError):
            return None

    def login_failed(request: Request, reason: str, code: str = "login") -> Response:
        security_log.warning(
            "login recusado", extra={"ip": _client_ip(request), "motivo": reason[:200]}
        )
        response = RedirectResponse(f"/?erro={code}", status_code=303)
        _clear_cookie(response, LOGIN_COOKIE, "lax")
        return response

    @app.get("/auth/callback")
    def callback(request: Request) -> Response:
        params = request.query_params
        if "error" in params:
            return login_failed(request, "o IdP devolveu erro")
        pending = read_login_cookie(request)
        state = params.get("state", "")
        if pending is None:
            return login_failed(request, "cookie de login em falta, inválido ou expirado")
        if not hmac.compare_digest(state.encode(), pending.state.encode()):
            return login_failed(request, "state não coincide")
        try:
            tokens = services.oidc.exchange_code(params.get("code", ""), pending)
            principal = services.oidc.verify_id_token(tokens.id_token, pending)
        except MfaMissingError as exc:
            return login_failed(request, str(exc), "mfa")
        except OidcError as exc:
            return login_failed(request, str(exc))
        session_id = services.sessions.create(
            SessionData(
                issuer=principal.issuer,
                subject=principal.subject,
                access_token=tokens.access_token,
                access_expires_at=services.clock() + tokens.expires_in,
                refresh_token=tokens.refresh_token,
                id_token=tokens.id_token,
            ),
            replaces=request.cookies.get(SESSION_COOKIE),
        )
        log.info("sessão criada", extra={"ip": _client_ip(request)})
        response = RedirectResponse("/", status_code=303)
        _clear_cookie(response, LOGIN_COOKIE, "lax")
        _set_cookie(response, SESSION_COOKIE, session_id, SESSION_MAX_AGE, "strict")
        return response

    @app.get("/auth/session")
    def session_status(request: Request) -> Response:
        if (problem := csrf_problem(request)) is not None:
            return reject_csrf(request, problem)
        data = services.sessions.load(request.cookies.get(SESSION_COOKIE))
        return JSONResponse({"autenticado": data is not None})

    @app.post("/auth/logout")
    def logout(request: Request) -> Response:
        if (problem := csrf_problem(request)) is not None:
            return reject_csrf(request, problem)
        session_id = request.cookies.get(SESSION_COOKIE)
        data = services.sessions.load(session_id)
        services.sessions.delete(session_id)
        response = JSONResponse(
            {"logout_url": services.oidc.logout_url(data.id_token if data else None)}
        )
        _clear_cookie(response, SESSION_COOKIE, "strict")
        return response

    # --- Proxy da API ---------------------------------------------------------------

    def fresh_session(session_id: str) -> SessionData | None:
        data = services.sessions.load(session_id)
        if data is None or data.access_expires_at - REFRESH_MARGIN > services.clock():
            return data

        def renew(current: SessionData) -> SessionData | None:
            # Outro pedido pode ter renovado enquanto este esperava pelo FOR UPDATE.
            if current.access_expires_at - REFRESH_MARGIN > services.clock():
                return current
            if current.refresh_token is None:
                return None
            try:
                tokens = services.oidc.refresh(current.refresh_token)
            except OidcError as exc:
                log.warning("renovação de tokens falhou", extra={"motivo": str(exc)})
                return None
            return SessionData(
                issuer=current.issuer,
                subject=current.subject,
                access_token=tokens.access_token,
                access_expires_at=services.clock() + tokens.expires_in,
                refresh_token=tokens.refresh_token or current.refresh_token,
                id_token=tokens.id_token or current.id_token,
            )

        return services.sessions.update(session_id, renew)

    def forward(request: Request, path: str, body: bytes, session_id: str) -> Response:
        data = fresh_session(session_id)
        if data is None:
            response = _deny(401, "sessão inválida ou expirada")
            _clear_cookie(response, SESSION_COOKIE, "strict")
            return response
        headers = {
            "Authorization": f"Bearer {data.access_token}",
            "Accept": request.headers.get("accept", "application/json")[:256],
            "X-Forwarded-For": _client_ip(request),
        }
        if body:
            headers["Content-Type"] = request.headers.get("content-type", "")[:128]
        url = f"{settings.api_base_url}/{path}"
        query = request.url.query
        try:
            with services.api.stream(
                request.method,
                url,
                params=httpx.QueryParams(query) if query else None,
                content=body or None,
                headers=headers,
                timeout=httpx.Timeout(30.0, connect=5.0),
                follow_redirects=False,
            ) as upstream:
                chunks: list[bytes] = []
                size = 0
                for chunk in upstream.iter_bytes():
                    size += len(chunk)
                    if size > MAX_UPSTREAM_BODY:
                        return _deny(502, "resposta da API demasiado grande")
                    chunks.append(chunk)
                status = upstream.status_code
                passthrough = {k: v for k in _PASSTHROUGH_HEADERS if (v := upstream.headers.get(k))}
        except httpx.HTTPError:
            log.exception("API inacessível")
            return _deny(502, "API indisponível")
        return Response(content=b"".join(chunks), status_code=status, headers=passthrough)

    @app.api_route("/api/{path:path}", methods=_METHODS)
    async def api_proxy(path: str, request: Request) -> Response:
        if (problem := csrf_problem(request)) is not None:
            return reject_csrf(request, problem)
        if not _API_PATH_RE.fullmatch(path) or len(request.url.query) > MAX_QUERY:
            return _deny(404, "não encontrado")
        session_id = request.cookies.get(SESSION_COOKIE)
        if not session_id:
            return _deny(401, "não autenticado")
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY):
            return _deny(413, "pedido demasiado grande")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return _deny(413, "pedido demasiado grande")
        return await run_in_threadpool(forward, request, path, body, session_id)

    return app
