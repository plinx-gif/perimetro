"""Login OIDC contra um Keycloak real e ataques ao fluxo (corre no lab-client).

O IdP simulado (lab/idp.py) prova que o BFF segue as regras; aqui o IdP é um Keycloak
real configurado como docs/idp.md manda (lab/keycloak/realm-lab.json), e o percurso
passa pelos formulários dele, como um browser:

- admin-kc: palavra-passe + TOTP -> sessão no painel -> API aceita o token do Keycloak
  (JWKS por https, amr com "mfa", audiência perimetro-api);
- sem-mfa-kc: o Keycloak deixa entrar só com palavra-passe (utilizador sem OTP), mas o
  BFF recusa a sessão: a MFA é exigida pelo Perímetro, não só pelo IdP;
- redirect_uri: outro anfitrião, sufixo, caminho a mais, http e query extra -> recusado
  pelo Keycloak sem redirecionar;
- state: callback com state alterado, repetido ou noutro browser -> sem sessão;
- PKCE: sem code_challenge, com método plain, e troca do código com o segredo do
  cliente roubado mas sem o code_verifier -> recusado;
- fluxos proibidos: implicit (response_type=token) e password grant -> recusados;
- TOTP errado recusado; força bruta: 5 palavras-passe erradas bloqueiam a conta.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import re
import struct
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx

SITE = "https://perimetro.lab.invalid"
REALM = "https://idp.lab.invalid/realms/lab"
SESSION = "__Host-perimetro_sessao"
SAME = {"Sec-Fetch-Site": "same-origin"}
KC = Path("/etc/lab/keycloak")
PASSWORD = (KC / "password").read_text().strip()
OTP_SECRET = (KC / "otp").read_text().strip()
CLIENT_SECRET = Path("/run/secrets/oidc_client_secret").read_text().strip()

failures: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FALHA ") + what, flush=True)
    if not cond:
        failures.append(what)


_used = {"counter": 0}


def totp() -> str:
    """RFC 6238 com o segredo tal como o Keycloak o guarda (bytes do texto). O Keycloak
    não aceita o mesmo código duas vezes: espera pelo intervalo seguinte se preciso."""
    while (counter := int(time.time()) // 30) <= _used["counter"]:
        time.sleep(1)
    _used["counter"] = counter
    mac = hmac.new(OTP_SECRET.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    pos = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[pos : pos + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def form_action(page: httpx.Response) -> str:
    m = re.search(r'<form[^>]*action="([^"]+)"', page.text)
    if not m:
        raise SystemExit(f"FALHA sem formulário na página do Keycloak ({page.status_code})")
    return html.unescape(m.group(1))


def start(client: httpx.Client) -> str:
    """/auth/login no BFF; devolve o URL de autorização do Keycloak.

    As fases anteriores (ZAP, browser) gastam o limite de logins por IP do BFF; um 429
    aqui é o limitador a funcionar, por isso espera o Retry-After e tenta de novo.
    """
    for _ in range(5):
        r = client.get(f"{SITE}/auth/login")
        if r.status_code != 429:
            break
        time.sleep(min(int(r.headers.get("retry-after", "5")), 60))
    return r.headers.get("location", "")


def with_query(url: str, **changes: str | None) -> str:
    parts = urlsplit(url)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    for k, v in changes.items():
        if v is None:
            q.pop(k, None)
        else:
            q[k] = v
    return urlunsplit(parts._replace(query=urlencode(q)))


def authenticate(
    client: httpx.Client, authorize: str, user: str, *, otp: str | None = None
) -> httpx.Response:
    """Formulários do Keycloak; devolve a última resposta (302 para o callback se OK)."""
    page = client.get(authorize)
    r = client.post(form_action(page), data={"username": user, "password": PASSWORD})
    if r.status_code == 200 and 'name="otp"' in r.text:
        r = client.post(form_action(r), data={"otp": otp if otp is not None else totp()})
    return r


def login(client: httpx.Client, user: str) -> httpx.Response:
    r = authenticate(client, start(client), user)
    callback = r.headers.get("location", "")
    if not callback.startswith(f"{SITE}/auth/callback?"):
        return r
    return client.get(callback)


def describe(r: httpx.Response) -> str:
    """Resumo de uma resposta falhada (estado, destino e mensagem do Keycloak)."""
    msg = re.search(r'kc-feedback-text">([^<]*)<|<title>([^<]*)<', r.text)
    detail = next((g for g in msg.groups() if g), "") if msg else ""
    return f"{r.status_code} {r.headers.get('location', '')[:80]} {detail.strip()[:80]}"


def has_session(client: httpx.Client) -> bool:
    return bool(client.cookies.get(SESSION, domain="perimetro.lab.invalid"))


def happy_and_mfa() -> None:
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        r = login(c, "admin-kc")
        if not has_session(c) and "erro=login" in r.headers.get("location", ""):
            # Visto no CI: logo a seguir ao arranque, o Keycloak 26 emitiu uma vez o código
            # sem pedir o TOTP (OTP condicional). O BFF recusa esse id_token (amr sem mfa),
            # que é o controlo do Perímetro; regista-se e repete-se com um cliente novo.
            print(f"aviso o Keycloak não pediu o TOTP e o BFF recusou ({describe(r)})")
            c.cookies.clear()
            r = login(c, "admin-kc")
        check(
            has_session(c),
            "admin-kc: palavra-passe + TOTP no Keycloak real -> sessão"
            + ("" if has_session(c) else f" ({describe(r)})"),
        )
        me = c.get(f"{SITE}/api/v1/me", headers=SAME)
        check(
            me.status_code == 200 and me.json().get("email") == "admin-kc@lab.invalid",
            f"API aceita o token do Keycloak (JWKS https, amr mfa, aud) ({me.status_code})",
        )
        orgs = me.json().get("organizations", []) if me.status_code == 200 else []
        check(
            [o["name"] for o in orgs] == ["Lab Keycloak"],
            f"utilizador do Keycloak ligado à organização pelo sub ({orgs})",
        )
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        r = authenticate(c, start(c), "sem-mfa-kc")
        callback = r.headers.get("location", "")
        check(
            "code=" in callback and callback.startswith(f"{SITE}/auth/callback?"),
            "sem-mfa-kc: Keycloak sem OTP",
        )
        c.get(callback)
        check(not has_session(c), "sem-mfa-kc: o BFF recusa a sessão (amr sem mfa)")
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        r = authenticate(c, start(c), "admin-kc", otp="000000")
        check(
            r.status_code == 200 and 'name="otp"' in r.text and not has_session(c),
            "TOTP errado recusado pelo Keycloak",
        )


def redirect_uri() -> None:
    evil = [
        "https://evil.lab.invalid/auth/callback",
        "https://perimetro.lab.invalid.evil.lab.invalid/auth/callback",
        "https://perimetro.lab.invalid/auth/callback/../../roubo",
        "https://perimetro.lab.invalid/auth/callbackx",
        "http://perimetro.lab.invalid/auth/callback",
        "https://perimetro.lab.invalid/auth/callback?proximo=https://evil.lab.invalid",
        "https://perimetro.lab.invalid@evil.lab.invalid/auth/callback",
    ]
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        base = start(c)
        for uri in evil:
            r = c.get(with_query(base, redirect_uri=uri))
            loc = r.headers.get("location", "")
            check(
                r.status_code == 400 and not loc,
                f"redirect_uri {uri} recusado sem redirecionar ({r.status_code})",
            )


def state_attacks() -> None:
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        r = authenticate(c, start(c), "admin-kc")
        callback = r.headers.get("location", "")
        tampered = with_query(callback, state="estado-forjado")
        c.get(tampered)
        check(not has_session(c), "callback com state alterado: sem sessão")
    # Login CSRF: o callback legítimo aberto noutro browser (sem o cookie de login).
    with httpx.Client(follow_redirects=False, timeout=30) as victim:
        with httpx.Client(follow_redirects=False, timeout=30) as attacker:
            r = authenticate(attacker, start(attacker), "admin-kc")
            callback = r.headers.get("location", "")
        victim.get(callback)
        check(not has_session(victim), "callback de outra pessoa (login CSRF): sem sessão")
    # Repetição: o mesmo callback duas vezes só dá uma sessão.
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        r = authenticate(c, start(c), "admin-kc")
        callback = r.headers.get("location", "")
        c.get(callback)
        first = has_session(c)
        c.cookies.delete(SESSION, domain="perimetro.lab.invalid")
        c.get(callback)
        check(first and not has_session(c), "callback repetido: o código só serve uma vez")


def pkce_attacks() -> None:
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        base = start(c)
        no_pkce = with_query(base, code_challenge=None, code_challenge_method=None)
        r = c.get(no_pkce)
        loc = r.headers.get("location", "")
        check(
            "error=invalid_request" in loc or r.status_code == 400,
            f"pedido sem PKCE recusado ({r.status_code} {loc[:80]})",
        )
        plain = with_query(base, code_challenge="a" * 43, code_challenge_method="plain")
        r = c.get(plain)
        loc = r.headers.get("location", "")
        check(
            "error=invalid_request" in loc or r.status_code == 400,
            f"PKCE plain recusado ({r.status_code} {loc[:80]})",
        )
        for flow in ("token", "id_token token"):
            r = c.get(with_query(base, response_type=flow))
            loc = r.headers.get("location", "")
            check(
                "error=" in loc or r.status_code == 400,
                f"fluxo implícito response_type={flow} recusado ({loc[:80]})",
            )
    # Código intercetado + segredo do cliente roubado, sem o code_verifier do BFF. Um
    # código novo por tentativa: o Keycloak invalida o código à primeira tentativa.
    basic = base64.b64encode(f"perimetro-painel:{CLIENT_SECRET}".encode()).decode()
    token_url = f"{REALM}/protocol/openid-connect/token"
    for label, extra in (
        ("sem code_verifier", {}),
        ("verifier errado", {"code_verifier": "b" * 64}),
    ):
        with httpx.Client(follow_redirects=False, timeout=30) as c:
            r = authenticate(c, start(c), "admin-kc")
            code = parse_qs(urlsplit(r.headers.get("location", "")).query).get("code", [""])[0]
            data = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": f"{SITE}/auth/callback",
                **extra,
            }
            t = c.post(token_url, data=data, headers={"Authorization": f"Basic {basic}"})
            check(
                bool(code) and t.status_code == 400 and "PKCE" in t.text,
                f"código intercetado + segredo roubado, {label}: recusado pelo PKCE ({t.text[:90]})",
            )
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        pwd = c.post(
            token_url,
            data={"grant_type": "password", "username": "admin-kc", "password": PASSWORD},
            headers={"Authorization": f"Basic {basic}"},
        )
        check(
            pwd.status_code in (400, 401) and "access_token" not in pwd.text,
            f"password grant (direct access) recusado ({pwd.status_code})",
        )


def brute_force() -> None:
    with httpx.Client(follow_redirects=False, timeout=30) as c:
        for i in range(5):
            page = c.get(start(c))
            c.post(form_action(page), data={"username": "bruto-kc", "password": f"errada-{i}"})
        page = c.get(start(c))
        r = c.post(form_action(page), data={"username": "bruto-kc", "password": PASSWORD})
        check(
            r.status_code == 200 and "location" not in r.headers,
            "força bruta: depois de 5 erros a palavra-passe certa já não entra",
        )


def main() -> int:
    happy_and_mfa()
    redirect_uri()
    state_attacks()
    pkce_attacks()
    brute_force()
    print("RESULTADO:", "FALHA" if failures else "OK", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
