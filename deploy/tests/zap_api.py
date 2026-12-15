"""ZAP ativo e autenticado contra a API, no laboratório.

Corre depois de api_e2e.py (precisa da organização "Lab A", do domínio verificado e de
um scan). Gera a OpenAPI a partir do próprio código, com os ids reais como valores de
exemplo, para o ZAP atacar rotas que existem em vez de receber 404 em tudo. O token é
do IdP de laboratório (admin-a, com MFA).

Falha com qualquer FAIL ou WARN que não esteja revisto em lab/zap/rules-api.tsv, ou se a
API deixar de responder durante o ataque.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - só docker compose com argumentos fixos
import sys
import time
from pathlib import Path
from typing import Any, cast

import httpx

from perimetro.api.app import Services, create_app

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_support import LAB, token

API_HOST = "http://127.0.0.1:8000"  # porta local do laboratório
API_EDGE = "http://172.31.254.10:8000"  # como o ZAP a vê, na rede edge
DEPLOY = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "lab/compose.lab.yaml"]


def ids(bearer: dict[str, str]) -> dict[str, str]:
    c = httpx.Client(base_url=API_HOST, headers=bearer, timeout=30)
    orgs = c.get("/v1/me").raise_for_status().json()["organizations"]
    org = next(m["id"] for m in orgs if m["name"] == "Lab A")
    domains = c.get(f"/v1/orgs/{org}/domains").raise_for_status().json()
    scans = c.get(f"/v1/orgs/{org}/scans").raise_for_status().json()
    if not domains or not scans:
        raise SystemExit("FALHA: correr primeiro api_e2e.py (sem domínio ou scan)")
    return {"org_id": org, "domain_id": domains[0]["id"], "scan_id": scans[0]["id"]}


def spec(values: dict[str, str]) -> dict[str, Any]:
    app = create_app(cast(Any, Services)(db=None, verifier=None, txt_lookup=None))
    doc = app.openapi()
    doc["servers"] = [{"url": API_EDGE}]
    for item in doc["paths"].values():
        for op in item.values():
            for param in op.get("parameters", []):
                if param["in"] == "path" and param["name"] in values:
                    param["schema"]["default"] = values[param["name"]]
                    param["example"] = values[param["name"]]
    return doc


def main() -> int:
    bearer = token("admin-a", exp=int(time.time()) + 3600)
    values = ids({"Authorization": f"Bearer {bearer}"})
    out = LAB / "zap"
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o755)  # noqa: S103 - o ZAP (uid 1000) lê; dados de lab, não segredos
    path = out / "openapi.json"
    path.write_text(json.dumps(spec(values)))
    os.chmod(path, 0o644)

    cmd = [
        *COMPOSE,
        "--profile",
        "zap",
        "run",
        "--rm",
        "--no-deps",
        "-v",
        f"{path}:/zap/api/openapi.json:ro",
        "-e",
        "ZAP_AUTH_HEADER=Authorization",
        "-e",
        f"ZAP_AUTH_HEADER_VALUE=Bearer {bearer}",
        "-e",
        "ZAP_AUTH_HEADER_SITE=172.31.254.10",
        "lab-zap",
        "zap-api-scan.py",
        "-t",
        "/zap/api/openapi.json",
        "-f",
        "openapi",
        "-c",
        "/zap/rules/rules-api.tsv",
        "-z",
        "-silent",  # sem atualizações de extras em execução: só a imagem fixada
        "-T",
        "20",
        "-l",
        "WARN",  # mostra os URL dos avisos (sem -s)
    ]
    rc = subprocess.run(cmd, cwd=DEPLOY, check=False).returncode  # nosec B603
    alive = httpx.get(f"{API_HOST}/healthz", timeout=5).status_code == 200
    print(("ok    " if alive else "FALHA ") + "API responde depois do ataque do ZAP")
    print(("ok    " if rc == 0 else "FALHA ") + f"ZAP API scan (rc={rc})")
    return 0 if rc == 0 and alive else 1


if __name__ == "__main__":
    sys.exit(main())
