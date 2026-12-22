"""ZAP ativo e autenticado contra o painel, com uma sessão OIDC real (pelo Caddy e pelo BFF).

O zap_api.py ataca a API diretamente com um token. Este ataca o que um browser vê: o
login passa pelo IdP do laboratório (código + PKCE), o cookie __Host- de sessão vai em
cada pedido do ZAP, com os cabeçalhos anti-CSRF que o painel envia, e o alvo é
https://perimetro.lab.invalid/api/... pelo Caddy e pelo BFF. A OpenAPI é gerada a partir
do código com os ids reais do seed_lab.py, e acrescenta as rotas /auth do BFF.

Falha com qualquer FAIL ou WARN que não esteja revisto em lab/zap/rules-painel.tsv, se a
sessão deixar de valer durante o ataque (o ataque teria passado a ser anónimo) ou se o
painel deixar de responder.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess  # nosec B404 - só docker compose com argumentos fixos
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_support import LAB
from zap_api import spec

DEPLOY = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "lab/compose.lab.yaml"]
SITE = "https://perimetro.lab.invalid"
SESSION = "__Host-perimetro_sessao"


def client(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [*COMPOSE, "--profile", "e2e", "run", "--rm", "--no-deps", "-T", "lab-client"]
    return subprocess.run(  # nosec B603
        [*cmd, "/opt/tests/painel_sessao.py", *args],
        cwd=DEPLOY,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def login(user: str) -> str:
    out = client("login", user)
    for line in out.stdout.splitlines():
        if line.startswith("SESSAO="):
            return line.removeprefix("SESSAO=")
    raise SystemExit(f"FALHA login de {user} no painel: {out.stdout}{out.stderr}")


def panel_spec(values: dict[str, str]) -> dict[str, Any]:
    doc = spec(values)
    doc["servers"] = [{"url": SITE}]
    # A API está atrás do BFF em /api; /healthz não passa pelo BFF.
    doc["paths"] = {f"/api{p}": item for p, item in doc["paths"].items() if p != "/healthz"}
    # Rota do próprio BFF com a sessão. O /auth/callback fica de fora: tem o limite
    # apertado do BFF (auth=1:30) e as regras diferenciais do ZAP (SQLi booleano)
    # comparam 429 com 400 e dão falsos positivos. O code e o state não chegam à BD (o
    # state compara-se com o cookie de login, o code vai para o IdP); a injeção do code
    # OAuth é testada no bff_e2e.py e contra o Keycloak real (keycloak_e2e.py).
    doc["paths"]["/auth/session"] = {
        "get": {"responses": {"200": {"description": "estado da sessão"}}}
    }
    return doc


def replacer(headers: dict[str, str]) -> list[str]:
    """Cabeçalhos fixos em todos os pedidos do ZAP (regras do Replacer)."""
    opts: list[str] = []
    for i, (name, value) in enumerate(headers.items()):
        p = f"replacer.full_list({i})"
        opts += [
            f"-config {p}.description=perimetro-{i}",
            f"-config {p}.enabled=true",
            f"-config {p}.matchtype=REQ_HEADER",
            f"-config {p}.matchstr={name}",
            f"-config {p}.regex=false",
            f"-config {p}.replacement={value}",
        ]
    return opts


def forwarded(since: str) -> dict[str, int]:
    """Pedidos que o BFF passou à API desde ``since``, por estado HTTP. O BFF só passa à
    API pedidos com uma sessão válida: é a prova de que o ataque foi autenticado."""
    logs = subprocess.run(  # nosec B603
        [*COMPOSE, "logs", "--no-color", "--no-log-prefix", "--since", since, "bff"],
        cwd=DEPLOY,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    by_status: dict[str, int] = {}
    for m in re.finditer(
        r'HTTP Request: \w+ http://[^ ]+:8000/v1/[^ ]* \\"HTTP/[\d.]+ (\d{3})', logs
    ):
        by_status[m.group(1)] = by_status.get(m.group(1), 0) + 1
    return by_status


def main() -> int:
    values = json.loads((LAB / "ataques.json").read_text())
    cookie = login("admin-a")
    out = LAB / "zap-painel"
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o777)  # noqa: S103 - o ZAP (uid 1000) escreve o relatório; dados de lab
    path = out / "openapi.json"
    path.write_text(json.dumps(panel_spec(values)))
    os.chmod(path, 0o644)

    headers = {
        "Cookie": f"{SESSION}={cookie}",
        "Origin": SITE,
        "X-Perimetro-Csrf": "1",
        "Sec-Fetch-Site": "same-origin",
    }
    cmd = [
        *COMPOSE,
        "--profile",
        "zap",
        "run",
        "--rm",
        "--no-deps",
        "-v",
        f"{out}:/zap/wrk/out",
        "lab-zap",
        "zap-api-scan.py",
        "-t",
        "/zap/wrk/out/openapi.json",
        "-f",
        "openapi",
        "-c",
        "/zap/rules/rules-painel.tsv",
        "-J",
        "out/relatorio.json",
        "-z",
        " ".join(["-silent", *replacer(headers)]),
        "-T",
        "20",
        "-l",
        "WARN",
    ]
    start = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    rc = subprocess.run(cmd, cwd=DEPLOY, check=False).returncode  # nosec B603
    statuses = forwarded(start)
    total = sum(statuses.values())
    print(f"      pedidos autenticados que chegaram à API pelo BFF: {total} {statuses}")
    report = out / "relatorio.json"
    if report.exists():
        data = json.loads(report.read_text())
        alerts = [a for s in data.get("site", []) for a in s.get("alerts", [])]
        print(f"ZAP painel: {len(alerts)} tipos de alerta no relatório")
        for a in alerts:
            print(
                f"      {a.get('pluginid')} {a.get('riskdesc')} {a.get('alert')} ({a.get('count')})"
            )
    alive = client("check", cookie)
    print(
        ("ok    " if alive.returncode == 0 else "FALHA ") + "sessão ainda válida no fim do ataque"
    )
    authed = total >= 500 and statuses.get("500", 0) == 0
    print(
        ("ok    " if authed else "FALHA ")
        + "ataque autenticado (>= 500 pedidos pelo BFF, 0 erros 500)"
    )
    print(("ok    " if rc == 0 else "FALHA ") + f"ZAP ativo ao painel com sessão OIDC (rc={rc})")
    return 0 if rc == 0 and alive.returncode == 0 and authed else 1


if __name__ == "__main__":
    sys.exit(main())
