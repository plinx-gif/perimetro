"""Um scan real pela API com a KEK no KMS (usado por kms_e2e.sh).

O processador só grava o resultado de um passo se conseguir a DEK da organização, que
está embrulhada pelo Transit do OpenBao: um scan "done" com os 4 passos ok prova que o
caminho KMS -> DEK -> provas cifradas funciona na stack real.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_e2e import API, auth, wait_scan
from lab_support import LAB


def main() -> int:
    ids = json.loads((LAB / "ataques.json").read_text())
    c = httpx.Client(base_url=API, timeout=30)
    org = ids["org_id"]
    r = c.post(
        f"/v1/orgs/{org}/scans",
        json={"domain_id": ids["domain_id"], "hostnames": ["alvo.example.com"]},
        headers=auth("admin-a"),
    )
    if r.status_code != 202:
        print(f"FALHA scan recusado ({r.status_code} {r.text[:200]})")
        return 1
    state = wait_scan(c, org, r.json())
    steps = state.get("steps", [])
    good = state["status"] == "done" and steps and all(s["status"] == "ok" for s in steps)
    print(("ok    " if good else "FALHA ") + f"scan com a KEK no KMS: {state['status']} {steps}")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
