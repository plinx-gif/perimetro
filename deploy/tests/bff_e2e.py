"""Ponta a ponta pelo Caddy e pelo BFF, como um browser (corre no contentor lab-client).

Fluxo: página do painel com os cabeçalhos de segurança -> login OIDC no IdP do
laboratório (código + PKCE) -> cookie de sessão -> API através do BFF -> CSRF ->
exportação -> logout. Também prova que o X-Forwarded-For do cliente é ignorado e que
um utilizador sem MFA não entra.

Imprime ``IP_CLIENTE=...`` para o script de shell confirmar a auditoria na BD.
"""

from __future__ import annotations

import socket
import sys
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

SITE = "https://perimetro.lab.invalid"
IDP = "idp.lab.invalid"
SAME = {"Sec-Fetch-Site": "same-origin"}
UNSAFE = {**SAME, "Origin": SITE, "X-Perimetro-Csrf": "1"}

failures: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FALHA ") + what, flush=True)
    if not cond:
        failures.append(what)


def set_cookies(response: httpx.Response, name: str) -> list[str]:
    return [h for h in response.headers.get_list("set-cookie") if h.startswith(f"{name}=")]


def login(client: httpx.Client, user: str) -> httpx.Response:
    """Segue o fluxo como um browser, passo a passo, e devolve a resposta do callback."""
    client.cookies.set("lab_user", user, domain=IDP)
    start = client.get(f"{SITE}/auth/login")
    location = start.headers.get("location", "")
    check(
        start.status_code == 303 and location.startswith(f"https://{IDP}/"),
        f"{user}: login redireciona para o IdP",
    )
    query = dict(p.split("=", 1) for p in urlsplit(location).query.split("&"))
    check(
        query.get("code_challenge_method") == "S256", f"{user}: PKCE S256 no pedido de autorização"
    )
    authorize = client.get(location)
    callback = authorize.headers.get("location", "")
    check(
        callback.startswith(f"{SITE}/auth/callback?"), f"{user}: IdP devolve ao callback registado"
    )
    return client.get(callback)


SESSION = "__Host-perimetro_sessao"
LOGIN = "__Host-perimetro_login"


def authorize_only(client: httpx.Client, user: str) -> str:
    """Faz /auth/login e o authorize no IdP, mas devolve o URL do callback sem o abrir."""
    client.cookies.set("lab_user", user, domain=IDP)
    start = client.get(f"{SITE}/auth/login")
    return client.get(start.headers.get("location", "")).headers.get("location", "")


def session_hardening() -> None:
    """Gestão de sessão e OAuth (OWASP WSTG-SESS-03 e -06, RFC 9700).

    Derivado das técnicas de hunt-session e hunt-oauth: o que um atacante tenta para
    se colar à sessão de outra pessoa ou reutilizar o código de autorização dela.
    """
    planted = "sessao-plantada-pelo-atacante-0000000000000"
    # 1. Fixação: um id de sessão posto pelo atacante nunca passa a valer.
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        client.cookies.set(SESSION, planted, domain="perimetro.lab.invalid")
        login(client, "admin-a")
        issued = client.cookies.get(SESSION, domain="perimetro.lab.invalid")
        check(bool(issued) and issued != planted, "fixação: o login emite um id novo")
    with httpx.Client(follow_redirects=False, timeout=30) as attacker:
        attacker.cookies.set(SESSION, planted, domain="perimetro.lab.invalid")
        check(
            attacker.get(f"{SITE}/api/v1/me", headers=SAME).status_code == 401,
            "fixação: o id plantado não autentica depois do login da vítima",
        )

    # 2. Logout: o valor antigo do cookie, reenviado noutro cliente, já não serve.
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        login(client, "admin-a")
        stolen = client.cookies.get(SESSION, domain="perimetro.lab.invalid") or ""
        client.post(f"{SITE}/auth/logout", headers=UNSAFE)
    with httpx.Client(follow_redirects=False, timeout=30) as replay:
        replay.cookies.set(SESSION, stolen, domain="perimetro.lab.invalid")
        check(
            bool(stolen) and replay.get(f"{SITE}/api/v1/me", headers=SAME).status_code == 401,
            "logout: o cookie roubado antes do logout deixa de funcionar",
        )

    # 3. Injeção do código: o callback (code + state) da vítima, aberto num browser sem o
    #    cookie de login dela, não cria sessão. O cookie liga state, nonce e PKCE.
    with httpx.Client(follow_redirects=False, timeout=30) as victim:
        leaked = authorize_only(victim, "admin-a")
    with httpx.Client(follow_redirects=False, timeout=30) as attacker:
        injected = attacker.get(leaked) if leaked else None
        check(
            injected is not None
            and injected.headers.get("location") == "/?erro=login"
            and not set_cookies(injected, SESSION),
            "OAuth: callback da vítima noutro browser não dá sessão",
        )

    # 4. Reutilização: o mesmo callback aberto duas vezes só dá uma sessão, mesmo com o
    #    cookie de login reposto (o state passa; é o código de uso único que trava).
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        callback = authorize_only(client, "admin-a")
        pending = client.cookies.get(LOGIN, domain="perimetro.lab.invalid") or ""
        first = client.get(callback)
        client.cookies.set(LOGIN, pending, domain="perimetro.lab.invalid")
        again = client.get(callback)
        check(
            bool(set_cookies(first, SESSION))
            and again.headers.get("location") == "/?erro=login"
            and not set_cookies(again, SESSION),
            "OAuth: o código de autorização só serve uma vez",
        )


def origin_and_host() -> None:
    """CORS, cabeçalhos de host e redirecionamentos (hunt-cors, hunt-host-header,
    hunt-open-redirect): nada do que o atacante põe no pedido aparece na resposta."""
    evil = "https://evil.example"
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        login(client, "admin-a")
        for method in ("GET", "OPTIONS"):
            r = client.request(
                method,
                f"{SITE}/api/v1/me",
                headers={
                    **SAME,
                    "Origin": evil,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "x-perimetro-csrf",
                },
            )
            leaked = {k for k in r.headers if k.lower().startswith("access-control-")}
            check(not leaked, f"CORS: {method} com Origin alheia sem Access-Control-* {leaked}")
        start = client.get(
            f"{SITE}/auth/login?next={evil}&return_to={evil}&redirect_uri={evil}",
            headers={"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"},
        )
        location = start.headers.get("location", "")
        query = dict(p.split("=", 1) for p in urlsplit(location).query.split("&") if "=" in p)
        check(
            location.startswith(f"https://{IDP}/")
            and "evil" not in location
            and query.get("redirect_uri", "").startswith("https%3A%2F%2Fperimetro.lab.invalid"),
            "login ignora next, return_to, redirect_uri e X-Forwarded-Host do cliente",
        )


def main() -> int:
    my_ip = socket.gethostbyname(socket.gethostname())
    print(f"IP_CLIENTE={my_ip}", flush=True)
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        page = client.get(f"{SITE}/")
        csp = page.headers.get("content-security-policy", "")
        check(
            page.status_code == 200 and '<div id="raiz">' in page.text, "painel servido pelo Caddy"
        )
        check(
            "script-src 'self'" in csp
            and "require-trusted-types-for 'script'" in csp
            and "frame-ancestors 'none'" in csp
            and "unsafe-inline" not in csp,
            f"CSP estrita: {csp}",
        )
        check(
            page.headers.get("strict-transport-security", "").startswith("max-age=63072000"), "HSTS"
        )
        check(page.headers.get("x-frame-options") == "DENY", "X-Frame-Options DENY")
        check(
            page.headers.get("cross-origin-embedder-policy") == "require-corp"
            and page.headers.get("cross-origin-opener-policy") == "same-origin",
            "COEP require-corp e COOP same-origin",
        )
        check("server" not in page.headers, "sem cabeçalho Server")
        check(
            page.headers.get("x-permitted-cross-domain-policies") == "none",
            "X-Permitted-Cross-Domain-Policies none",
        )
        for missing in ("/robots.txt", "/assets/nao-existe.js", "/.git/config", "/.env"):
            err = client.get(f"{SITE}{missing}")
            check(
                err.status_code == 404
                and err.headers.get("strict-transport-security", "").startswith("max-age=")
                and err.headers.get("x-frame-options") == "DENY"
                and err.headers.get("cache-control") == "no-store"
                and "server" not in err.headers
                and "text/html" not in err.headers.get("content-type", ""),
                f"{missing}: 404 com cabeçalhos de segurança, sem cache nem Server",
            )
        check(
            client.get(f"{SITE}/v1/me").headers.get("content-type", "").startswith("text/html"),
            "API não exposta pelo Caddy",
        )
        check(
            client.get(f"{SITE}/auth/session", headers=SAME).json() == {"autenticado": False},
            "sem sessão no início",
        )
        check(
            client.get(f"{SITE}/api/v1/me", headers=SAME).status_code == 401,
            "API pelo BFF exige sessão",
        )

        done = login(client, "admin-a")
        cookie = set_cookies(done, "__Host-perimetro_sessao")
        flags = cookie[0].lower() if cookie else ""
        check(
            done.status_code == 303
            and done.headers.get("location") == "/"
            and all(f in flags for f in ("httponly", "secure", "samesite=strict", "path=/"))
            and "domain=" not in flags,
            f"sessão criada com cookie __Host- HttpOnly/Secure/Strict: {flags[:120]}",
        )
        me = client.get(f"{SITE}/api/v1/me", headers=SAME)
        orgs: list[dict[str, Any]] = (
            me.json().get("organizations", []) if me.status_code == 200 else []
        )
        check(
            me.status_code == 200 and any(o["name"] == "Lab A" for o in orgs),
            f"/v1/me pelo BFF: {orgs}",
        )
        org = next((o["id"] for o in orgs if o["name"] == "Lab A"), "")

        url = f"{SITE}/api/v1/orgs/{org}/domains"
        check(
            client.post(url, json={"name": "example.org"}, headers=SAME).status_code == 403,
            "POST sem Origin nem cabeçalho anti-CSRF recusado",
        )
        check(
            client.post(
                url,
                json={"name": "example.org"},
                headers={**UNSAFE, "Origin": "https://evil.invalid"},
            ).status_code
            == 403,
            "POST de outra origem recusado",
        )
        check(
            client.get(url, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403,
            "leitura cross-site recusada",
        )
        created = client.post(
            url,
            json={"name": "example.org"},
            headers={**UNSAFE, "X-Forwarded-For": "203.0.113.99", "X-Real-IP": "203.0.113.99"},
        )
        check(
            created.status_code == 201, f"POST com as defesas CSRF aceite ({created.status_code})"
        )

        csv = client.get(f"{SITE}/api/v1/orgs/{org}/findings.csv", headers=SAME)
        check(
            csv.status_code == 200
            and csv.headers.get("content-disposition", "").startswith("attachment;")
            and "git-config" in csv.text,
            "exportação CSV pelo BFF",
        )
        check("set-cookie" not in csv.headers, "a API não define cookies através do BFF")

        out = client.post(f"{SITE}/auth/logout", headers=UNSAFE)
        target = out.json().get("logout_url", "") if out.status_code == 200 else ""
        check(
            target.startswith(f"https://{IDP}/realms/lab/protocol/openid-connect/logout?"),
            "logout devolve o end_session do IdP",
        )
        check(
            client.get(f"{SITE}/api/v1/me", headers=SAME).status_code == 401,
            "sessão terminada após logout",
        )
        back = client.get(target)
        check(
            back.status_code == 302 and back.headers.get("location") == f"{SITE}/",
            "IdP volta ao painel após logout",
        )

    with httpx.Client(follow_redirects=False, timeout=30) as other:
        refused = login(other, "sem-mfa")
        check(
            # Sem "mfa" no amr o BFF pede novo login com OTP (ADR 0044), sem sessão.
            refused.headers.get("location") == "/?erro=mfa"
            and not set_cookies(refused, "__Host-perimetro_sessao"),
            "utilizador sem MFA não recebe sessão (pede login com OTP)",
        )
    with httpx.Client(follow_redirects=False, timeout=30) as other:
        login(other, "admin-b")
        orgs_b = other.get(f"{SITE}/api/v1/me", headers=SAME).json().get("organizations", [])
        check(all(o["name"] != "Lab A" for o in orgs_b), "admin de outra organização não vê Lab A")
        check(
            other.get(f"{SITE}/api/v1/orgs/{org}/findings", headers=SAME).status_code == 404,
            "IDOR pelo BFF devolve 404",
        )

    session_hardening()
    origin_and_host()
    rate_limit()
    print("RESULTADO:", "FALHA" if failures else "OK", flush=True)
    return 1 if failures else 0


def rate_limit() -> None:
    """Rajada ao /auth/login: o BFF responde 429 com Retry-After (limite do lab: 1/s, 20).

    Cada pedido leva um X-Forwarded-For diferente: o limite conta pelo IP real (o
    Caddy é o único proxy de confiança), por isso rodar o cabeçalho não o contorna.
    Fica no fim do teste e espera que o balde volte a encher para os passos seguintes.
    """
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        codes = [
            client.get(f"{SITE}/auth/login", headers={"X-Forwarded-For": f"198.51.100.{i}"})
            for i in range(40)
        ]
    limited = [r for r in codes if r.status_code == 429]
    check(
        bool(limited) and all(r.status_code in (303, 429) for r in codes),
        f"rajada a /auth/login recebe 429 ({len(limited)}/40), mesmo a rodar X-Forwarded-For",
    )
    retry = limited[0].headers.get("retry-after", "") if limited else ""
    check(
        retry.isdigit() and limited[0].json() == {"detail": "demasiados pedidos"},
        f"429 com Retry-After ({retry}) e corpo JSON",
    )
    check(
        httpx.get(f"{SITE}/", timeout=30).status_code == 200,
        "o painel estático (Caddy) continua a responder durante o limite",
    )
    time.sleep(25)  # 1 pedido/s: o balde recupera para os scripts que correm a seguir


if __name__ == "__main__":
    sys.exit(main())
