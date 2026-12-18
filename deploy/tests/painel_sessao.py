"""Inicia sessão no painel como um browser e imprime o cookie (corre no lab-client).

  python -I /opt/tests/painel_sessao.py login admin-a   # imprime SESSAO=<valor>
  python -I /opt/tests/painel_sessao.py check <valor>   # 0 se a sessão ainda vale

Usa o mesmo fluxo do bff_e2e.py: /auth/login -> IdP do laboratório (código + PKCE) ->
/auth/callback -> cookie __Host- de sessão. Serve ao ZAP e ao Schemathesis, que atacam
o painel com uma sessão real em vez de um token passado à mão.
"""

from __future__ import annotations

import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bff_e2e
from bff_e2e import SAME, SESSION, SITE, login


def main(argv: list[str]) -> int:
    with httpx.Client(follow_redirects=False, timeout=30) as client:
        if argv[:1] == ["login"] and len(argv) == 2:
            login(client, argv[1])
            value = client.cookies.get(SESSION, domain="perimetro.lab.invalid")
            if not value or bff_e2e.failures:
                print("FALHA sem cookie de sessão")
                return 1
            print(f"SESSAO={value}")
            return 0
        if argv[:1] == ["check"] and len(argv) == 2:
            r = client.get(f"{SITE}/api/v1/me", headers={**SAME, "Cookie": f"{SESSION}={argv[1]}"})
            print(f"estado={r.status_code}")
            return 0 if r.status_code == 200 else 1
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
