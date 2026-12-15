"""Ataques dirigidos à API do laboratório (passo 3.4), com a stack em pé.

1. Tokens forjados contra a instalação real: assinatura de outra chave com o mesmo kid,
   alg none, HS256 com a chave pública como segredo, emissor e audiência errados,
   expirado, sem MFA. Todos 401.
2. Outra organização: o administrador da organização B tenta todas as rotas da
   organização A, com os identificadores reais. Nunca 2xx; só 404 ou 422.
3. sqlmap a cada parâmetro de caminho, de query e de corpo JSON, autenticado como
   administrador da organização A. Nenhuma injeção.

    SQLMAP=/caminho/sqlmap.py python3 -I tests/attack_api.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, cast

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_e2e import create_org
from lab_support import AUDIENCE, ISSUER, KID, token

from perimetro.api.app import Services, create_app

API = "http://127.0.0.1:8000"
failures: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FALHA ") + what, flush=True)
    if not cond:
        failures.append(what)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _hs256(claims: dict[str, Any], secret: bytes) -> str:
    """Confusão de algoritmo feita à mão (o PyJWT recusa usar um JWK como segredo)."""
    header = b64(json.dumps({"alg": "HS256", "kid": KID, "typ": "JWT"}).encode())
    payload = b64(json.dumps(claims).encode())
    mac = hmac.new(secret, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload}.{b64(mac)}"


def forged_tokens() -> dict[str, str]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "atk-a",
        "iat": now,
        "exp": now + 600,
        "amr": ["pwd", "otp", "mfa"],
    }
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (Path(__file__).resolve().parents[2] / "secrets/lab/jwks.json").read_bytes()
    header_none = b64(json.dumps({"alg": "none", "kid": KID, "typ": "JWT"}).encode())
    return {
        "outra chave com o mesmo kid": jwt.encode(
            claims, other, algorithm="RS256", headers={"kid": KID}
        ),
        "alg none": f"{header_none}.{b64(json.dumps(claims).encode())}.",
        "HS256 com o JWKS como segredo": _hs256(claims, public_pem),
        "emissor errado": token("atk-a", iss="https://idp.lab.invalid/outro"),
        "audiência errada": token("atk-a", aud="outra-api"),
        "expirado": token("atk-a", iat=now - 7200, exp=now - 3600),
        "sem MFA": token("atk-a", mfa=False),
        "kid desconhecido": jwt.encode(
            claims, other, algorithm="RS256", headers={"kid": "atacante"}
        ),
    }


def operations(values: dict[str, str]) -> list[dict[str, Any]]:
    """Operações do OpenAPI gerado do código, com os identificadores reais."""
    doc = create_app(cast(Any, Services)(db=None, verifier=None, txt_lookup=None)).openapi()
    schemas = doc["components"]["schemas"]
    ops = []
    for path, item in doc["paths"].items():
        for method, op in item.items():
            if not path.startswith("/v1/orgs/{org_id}"):
                continue
            url = path
            for name, value in values.items():
                url = url.replace("{" + name + "}", value)
            body = None
            ref = (
                op.get("requestBody", {})
                .get("content", {})
                .get("application/json", {})
                .get("schema", {})
                .get("$ref")
            )
            if ref:
                body = example(schemas[ref.rsplit("/", 1)[1]], values)
            query = {p["name"]: "10" for p in op.get("parameters", []) if p["in"] == "query"}
            ops.append(
                {"method": method.upper(), "path": path, "url": url, "body": body, "query": query}
            )
    return ops


def example(schema: dict[str, Any], values: dict[str, str]) -> dict[str, Any]:
    """Corpo válido mínimo para o sqlmap ter de onde partir."""
    out: dict[str, Any] = {}
    for name, prop in schema.get("properties", {}).items():
        if name == "domain_id":
            out[name] = values["domain_id"]
        elif name == "hostnames":
            out[name] = ["www.ataque.example.com"]
        elif name == "name":
            out[name] = "sqlmap.ataque.example.com"
        elif "enum" in prop:
            out[name] = prop["enum"][0]
        elif prop.get("type") == "integer":
            out[name] = prop.get("minimum", 1)
        elif prop.get("type") == "boolean":
            out[name] = True
        else:
            out[name] = "x"
    return out


def cross_tenant(c: httpx.Client, ops: list[dict[str, Any]], outsider: str) -> None:
    headers = {"Authorization": f"Bearer {outsider}"}
    leaks = []
    for op in ops:
        r = c.request(op["method"], op["url"], params=op["query"], json=op["body"], headers=headers)
        if r.status_code not in (404, 422):
            leaks.append(f"{op['method']} {op['path']} -> {r.status_code}")
    check(not leaks, f"organização B em {len(ops)} rotas da A: só 404/422 {leaks}")


def sqlmap(sqlmap_py: str, ops: list[dict[str, Any]], bearer: str) -> None:
    out = Path(tempfile.mkdtemp(prefix="sqlmap-"))
    for op in ops:
        # Marca * em cada identificador de caminho; query e JSON são testados por omissão.
        url = API + re.sub(r"([0-9a-f-]{36})", r"\1*", op["url"])
        if op["query"]:
            url += "?" + "&".join(f"{k}={v}" for k, v in op["query"].items())
        cmd = [
            sys.executable,
            sqlmap_py,
            "-u",
            url,
            "--method",
            op["method"],
            "-H",
            f"Authorization: Bearer {bearer}",
            "--batch",
            "--level",
            "3",
            "--risk",
            "2",
            "--technique",
            "BEUT",
            "--dbms",
            "PostgreSQL",
            "--flush-session",
            "--disable-coloring",
            "--output-dir",
            str(out),
            "--timeout",
            "10",
            "--retries",
            "1",
            # Recursos sem dados (scan, canal, agenda) respondem 404 ao pedido base: o
            # sqlmap continua a comparar as respostas em vez de desistir.
            "--ignore-code",
            "404",
        ]
        if op["body"] is not None:
            cmd += ["--data", json.dumps(op["body"]), "-H", "Content-Type: application/json"]
        run = subprocess.run(  # nosec B603 - ferramenta fixada, alvo local
            cmd, capture_output=True, text=True, timeout=900, check=False
        )
        text = run.stdout + run.stderr
        injectable = re.search(r"is vulnerable|appears to be injectable|sqlmap identified", text)
        # Prova positiva de que o sqlmap testou: sem esta frase pode ter abortado cedo.
        tested = re.search(r"do not appear to be injectable|does not seem to be injectable", text)
        ok = run.returncode == 0 and tested is not None and not injectable
        check(ok, f"sqlmap {op['method']} {op['path']}: testado, sem injeção")
        if not ok:
            print(text[-3000:])
    alive = httpx.get(f"{API}/healthz", timeout=5).status_code == 200
    check(alive, "API responde depois do sqlmap")


def main() -> int:
    sqlmap_py = os.environ.get("SQLMAP")
    if not sqlmap_py:
        raise SystemExit("indicar o caminho do sqlmap.py em SQLMAP")
    org_a = create_org("Ataque A", "atk-a")
    create_org("Ataque B", "atk-b")
    admin = token("atk-a", exp=int(time.time()) + 3600)
    outsider = token("atk-b", exp=int(time.time()) + 3600)
    c = httpx.Client(base_url=API, timeout=30)
    auth = {"Authorization": f"Bearer {admin}"}
    domain = (
        c.post(f"/v1/orgs/{org_a}/domains", json={"name": "ataque.example.com"}, headers=auth)
        .raise_for_status()
        .json()
    )
    values = {
        "org_id": org_a,
        "domain_id": domain["id"],
        "scan_id": "00000000-0000-4000-8000-000000000000",
        "channel_id": "00000000-0000-4000-8000-000000000001",
    }

    me = f"/v1/orgs/{org_a}/domains"
    for what, forged in forged_tokens().items():
        r = c.get(me, headers={"Authorization": f"Bearer {forged}"})
        check(r.status_code == 401, f"token forjado ({what}): 401 (recebido {r.status_code})")

    ops = operations(values)
    cross_tenant(c, ops, outsider)
    sqlmap(sqlmap_py, ops, admin)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
