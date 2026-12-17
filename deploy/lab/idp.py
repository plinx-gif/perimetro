"""IdP OIDC de laboratório (só para testes ponta a ponta; nunca em produção).

Implementa o mínimo de um IdP real, com as mesmas regras que o BFF tem de cumprir:
descoberta, authorization code com PKCE S256 obrigatório, redirect_uri registado,
código de uso único (60 s), autenticação do cliente por client_secret_basic, refresh
token rotativo de uso único, JWKS e logout com post_logout_redirect_uri registado.

O utilizador é escolhido pelo cookie ``lab_user`` do domínio do IdP (o teste define-o);
não há formulário de login. ``sem-mfa`` recebe tokens sem MFA no ``amr``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import ssl
import time
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives import serialization

ISSUER = "https://idp.lab.invalid/realms/lab"
BASE = "/realms/lab"
CLIENT_ID = "perimetro-painel"
SITE = "https://perimetro.lab.invalid"
REDIRECT_URI = f"{SITE}/auth/callback"
POST_LOGOUT = f"{SITE}/"
USERS = {"admin-a", "analyst-a", "viewer-a", "admin-b", "sem-mfa", "xss-a"}
# Num IdP real o utilizador edita o próprio email: "xss-a" traz um payload de XSS no
# claim email, que a API guarda e o painel mostra (teste de browser, browser_e2e.py).
XSS_EMAIL = '"><img src=x onerror="window.__xss=1">@lab.invalid'
LAB = Path(os.environ.get("LAB_DIR", "/etc/lab"))
KID = "lab-1"
ACCESS_TTL = 300

_codes: dict[str, dict[str, Any]] = {}
_refresh: dict[str, str] = {}


def _key() -> Any:
    return serialization.load_pem_private_key((LAB / "idp-key.pem").read_bytes(), None)


def _client_secret() -> str:
    return Path("/run/secrets/oidc_client_secret").read_text().strip()


def _tokens(sub: str, nonce: str | None) -> dict[str, Any]:
    now = int(time.time())
    amr = ["pwd"] if sub == "sem-mfa" else ["pwd", "otp", "mfa"]
    common = {"iss": ISSUER, "sub": sub, "iat": now, "exp": now + ACCESS_TTL, "amr": amr}
    email = XSS_EMAIL if sub == "xss-a" else f"{sub}@lab.invalid"
    access = {**common, "aud": "perimetro-api", "azp": CLIENT_ID, "jti": secrets.token_hex(8)}
    if sub == "xss-a":
        access["email"] = email
    ident = {**common, "aud": CLIENT_ID, "azp": CLIENT_ID, "email": email}
    if nonce is not None:
        ident["nonce"] = nonce
    key = _key()
    refresh = secrets.token_urlsafe(32)
    _refresh[refresh] = sub
    return {
        "access_token": jwt.encode(access, key, algorithm="RS256", headers={"kid": KID}),
        "id_token": jwt.encode(ident, key, algorithm="RS256", headers={"kid": KID}),
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "lab-idp"
    sys_version = ""
    timeout = 10

    def _send(self, status: int, body: Any = None, headers: dict[str, str] | None = None) -> None:
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, url: str) -> None:
        self._send(302, headers={"Location": url})

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == f"{BASE}/.well-known/openid-configuration":
            self._send(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                    "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                    "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
                    "end_session_endpoint": f"{ISSUER}/protocol/openid-connect/logout",
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        elif url.path == f"{BASE}/protocol/openid-connect/certs":
            self._send(200, json.loads((LAB / "jwks.json").read_text()))
        elif url.path == f"{BASE}/protocol/openid-connect/auth":
            self._authorize(query)
        elif url.path == f"{BASE}/protocol/openid-connect/logout":
            if query.get("post_logout_redirect_uri") != POST_LOGOUT:
                self._send(400, {"error": "invalid_request"})
            else:
                self._redirect(POST_LOGOUT)
        else:
            self._send(404, {"error": "not_found"})

    def _authorize(self, q: dict[str, str]) -> None:
        if q.get("client_id") != CLIENT_ID or q.get("redirect_uri") != REDIRECT_URI:
            # Nunca redirecionar para um redirect_uri não registado.
            self._send(400, {"error": "invalid_request"})
            return
        if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256":
            self._send(400, {"error": "invalid_request"})
            return
        if len(q.get("code_challenge", "")) != 43 or not q.get("state") or not q.get("nonce"):
            self._send(400, {"error": "invalid_request"})
            return
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        user = cookie["lab_user"].value if "lab_user" in cookie else "admin-a"
        if user not in USERS:
            self._send(400, {"error": "access_denied"})
            return
        code = secrets.token_urlsafe(24)
        _codes[code] = {
            "sub": user,
            "nonce": q["nonce"],
            "challenge": q["code_challenge"],
            "exp": time.time() + 60,
        }
        self._redirect(f"{REDIRECT_URI}?" + urlencode({"code": code, "state": q["state"]}))

    def _client_ok(self) -> bool:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            return False
        expected = quote(_client_secret(), safe="")
        return unquote(user) == CLIENT_ID and hmac.compare_digest(password, expected)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != f"{BASE}/protocol/openid-connect/token":
            self._send(404, {"error": "not_found"})
            return
        if not self._client_ok():
            self._send(401, {"error": "invalid_client"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length > 16384:
            self._send(413, {"error": "invalid_request"})
            return
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        grant = form.get("grant_type")
        if grant == "authorization_code":
            entry = _codes.pop(form.get("code", ""), None)
            if entry is None or entry["exp"] < time.time():
                self._send(400, {"error": "invalid_grant"})
                return
            verifier = form.get("code_verifier", "").encode()
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=")
            if form.get("redirect_uri") != REDIRECT_URI or not hmac.compare_digest(
                challenge.decode(), entry["challenge"]
            ):
                self._send(400, {"error": "invalid_grant"})
                return
            self._send(200, _tokens(entry["sub"], entry["nonce"]))
        elif grant == "refresh_token":
            sub = _refresh.pop(form.get("refresh_token", ""), None)
            if sub is None:
                self._send(400, {"error": "invalid_grant"})
                return
            self._send(200, _tokens(sub, None))
        else:
            self._send(400, {"error": "unsupported_grant_type"})

    def log_message(self, format: str, *args: object) -> None:
        # Sem query strings nos registos (códigos de autorização).
        print(f"lab-idp {self.command} {urlsplit(self.path).path} {args[1:2]}", flush=True)


class TlsServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], ctx: ssl.SSLContext) -> None:
        super().__init__(address, Handler)
        self.ctx = ctx

    def finish_request(self, request: Any, client_address: Any) -> None:
        request.settimeout(10)
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            return
        super().finish_request(tls, client_address)


def main() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(LAB / "tls" / "idp.crt", LAB / "tls" / "idp.key")
    print("lab-idp pronto em :443", flush=True)
    TlsServer(("0.0.0.0", 443), ctx).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
