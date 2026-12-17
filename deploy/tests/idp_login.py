"""Login completo no IdP incluído (ADR 0044), como o primeiro administrador o faria.

Chamado por idp_incluido.sh com o endereço do Keycloak, o site e a pasta de segredos.
Fala com o Keycloak como o Caddy (Host e X-Forwarded-Proto), guarda os cookies à mão (o
Keycloak marca-os Secure e o teste usa http na rede do contentor) e prova:

1. a palavra-passe temporária obriga a uma nova e a configurar o OTP;
2. sem as duas ações não há código de autorização;
3. o OTP configurado nesse login não conta como fator usado (``amr`` só com ``pwd``):
   o BFF pede um novo login com ``prompt=login``;
4. nesse login o OTP é pedido, um código errado é recusado e com o certo o token tem
   ``amr`` com ``mfa``, audiência ``perimetro-api`` e o emissor público.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import struct
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

KC, SITE, SECRETS = sys.argv[1], sys.argv[2], Path(sys.argv[3])
ORIGIN = f"https://{SITE}"
CALLBACK = f"{ORIGIN}/auth/callback"
REALM = "/idp/realms/perimetro/protocol/openid-connect"
HEADERS = {"Host": SITE, "X-Forwarded-Proto": "https", "X-Forwarded-Host": SITE}
cookies: dict[str, str] = {}
http = httpx.Client(timeout=20, follow_redirects=False)


def _local(url: str) -> str:
    parts = urlsplit(html.unescape(url))
    return f"{KC}{parts.path}" + (f"?{parts.query}" if parts.query else "")


def _send(method: str, url: str, data: dict[str, str] | None = None) -> httpx.Response:
    headers = dict(HEADERS)
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    resp = http.request(method, _local(url), data=data, headers=headers)
    for raw in resp.headers.get_list("set-cookie"):
        name, _, rest = raw.partition("=")
        cookies[name.strip()] = rest.split(";", 1)[0]
    return resp


def _form(page: httpx.Response) -> str:
    match = re.search(r'<form[^>]+action="([^"]+)"', page.text)
    assert match, f"formulário não encontrado (HTTP {page.status_code})"
    return match.group(1)


def _totp(secret: str, at: float) -> str:
    counter = struct.pack(">Q", int(at) // 30)
    digest = hmac.new(secret.encode(), counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _start(*, prompt_login: bool = False) -> tuple[httpx.Response, str]:
    if not prompt_login:
        cookies.clear()
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    query = urlencode(
        {
            "client_id": "perimetro-painel",
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": CALLBACK,
            "state": secrets.token_urlsafe(12),
            "nonce": secrets.token_urlsafe(12),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            **({"prompt": "login"} if prompt_login else {}),
        }
    )
    page = _send("GET", f"{ORIGIN}{REALM}/auth?{query}")
    assert page.status_code == 200, page.status_code
    return page, verifier


def _follow(resp: httpx.Response) -> httpx.Response:
    """Segue redirecionamentos dentro do Keycloak; pára no callback do painel."""
    for _ in range(5):
        location = resp.headers.get("location", "")
        if resp.status_code not in (302, 303) or location.startswith(CALLBACK):
            return resp
        resp = _send("GET", location)
    return resp


def _code(resp: httpx.Response) -> str | None:
    location = resp.headers.get("location", "")
    if resp.status_code in (302, 303) and location.startswith(CALLBACK):
        return parse_qs(urlsplit(location).query).get("code", [None])[0]
    return None


def main() -> None:
    email = "admin@exemplo.pt"
    temp = (SECRETS / "idp" / "admin_temp.txt").read_text().strip()
    client_secret = (SECRETS / "oidc_client_secret.txt").read_text().strip()
    new_password = "Nova-" + secrets.token_urlsafe(16)

    page, verifier = _start()
    page = _follow(_send("POST", _form(page), {"username": email, "password": temp}))
    # As ações obrigatórias (nova palavra-passe e OTP) vêm pela ordem que o Keycloak
    # escolher; nenhuma pode ser saltada e só depois das duas há código.
    seen: set[str] = set()
    code = None
    otp_secret = ""
    for _ in range(4):
        code = _code(page)
        if code is not None:
            break
        if 'name="password-new"' in page.text:
            seen.add("palavra-passe")
            data = {"password-new": new_password, "password-confirm": new_password}
        else:
            match = re.search(r'name="totpSecret"\s+value="([^"]+)"', page.text) or re.search(
                r'id="totpSecret"[^>]*value="([^"]+)"', page.text
            )
            assert match, f"página inesperada (HTTP {page.status_code})"
            seen.add("otp")
            otp_secret = html.unescape(match.group(1))
            data = {
                "totp": _totp(otp_secret, time.time()),
                "totpSecret": otp_secret,
                "userLabel": "teste",
            }
        page = _follow(_send("POST", _form(page), data))
    assert seen == {"palavra-passe", "otp"}, f"ações obrigatórias em falta: {seen}"
    assert code, f"sem código depois das ações obrigatórias (HTTP {page.status_code})"
    print("ok: a palavra-passe temporária obriga a uma nova e a configurar o OTP")
    claims = _claims(code, verifier, client_secret)
    # O OTP configurado durante o login não conta como fator usado nesse login: o token
    # sai só com "pwd" e a API e o BFF recusam-no. O BFF manda voltar a entrar com
    # prompt=login (ADR 0044), o que pede palavra-passe e OTP.
    assert "mfa" not in claims.get("amr", []), claims.get("amr")
    print(f"ok: 1.º login (OTP acabado de configurar) dá amr={claims.get('amr')}: API recusa")

    page, verifier = _start(prompt_login=True)
    page = _follow(_send("POST", _form(page), {"username": email, "password": new_password}))
    assert _code(page) is None and 'name="otp"' in page.text, "segundo login sem OTP"
    wrong = _follow(_send("POST", _form(page), {"otp": "000000"}))
    assert _code(wrong) is None, "OTP errado aceite"
    print("ok: o login seguinte pede OTP e recusa um código errado")
    # O Keycloak não aceita o mesmo código duas vezes: espera pela janela seguinte.
    time.sleep(31 - time.time() % 30)
    page = _follow(_send("POST", _form(wrong), {"otp": _totp(otp_secret, time.time())}))
    code = _code(page)
    assert code, f"OTP certo recusado (HTTP {page.status_code})"
    claims = _claims(code, verifier, client_secret)
    audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    assert "mfa" in claims.get("amr", []), claims.get("amr")
    assert "perimetro-api" in audience, audience
    assert claims["iss"] == f"{ORIGIN}/idp/realms/perimetro", claims["iss"]
    print(f"ok: token com amr={claims['amr']}, aud inclui perimetro-api, iss correto")


def _claims(code: str, verifier: str, client_secret: str) -> dict[str, object]:
    token = http.post(
        f"{KC}{REALM}/token",
        headers=HEADERS,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
            "client_id": "perimetro-painel",
            "client_secret": client_secret,
        },
    )
    assert token.status_code == 200, token.text[:200]
    body = token.json()["access_token"].split(".")[1]
    claims: dict[str, object] = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return claims


if __name__ == "__main__":
    main()
