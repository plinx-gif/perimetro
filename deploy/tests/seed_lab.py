"""Dados mínimos para os ataques autenticados ao laboratório (lab_ataques.sh).

Cria as organizações "Lab A" (admin-a) e "Lab B" (admin-b), regista
e verifica example.com na Lab A e corre UM scan real ao alvo, para haver achados, um
scan e um canal de alertas com ids reais. Escreve os ids em secrets/lab/ataques.json,
que o ZAP, o Schemathesis e o Playwright leem.

É a parte do api_e2e.py que cria estado, sem as verificações nem o 2.º scan.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_e2e import API, auth, compose, create_org, wait_api, wait_scan
from lab_support import LAB, write_txt

XSS_ORGS = (
    '<img src=x onerror="window.__xss=1">',
    '<svg onload="window.__xss=2"></svg><script>window.__xss=3</script>',
)


def main() -> int:
    wait_api()
    org = create_org("Lab A", "admin-a")
    other = create_org("Lab B", "admin-b")
    # Organizações com payloads de XSS no nome (texto guardado e mostrado pelo painel),
    # para o teste de browser (browser_e2e.py); o xss-a é admin das duas.
    for name in XSS_ORGS:
        create_org(name, "xss-a")
    c = httpx.Client(base_url=API, timeout=30)
    admin = auth("admin-a")

    domain = c.post(f"/v1/orgs/{org}/domains", json={"name": "example.com"}, headers=admin)
    domain.raise_for_status()
    dom = domain.json()
    write_txt(dom["txt_record_value"])
    compose("restart", "resolver")
    time.sleep(2)
    verified = c.post(f"/v1/orgs/{org}/domains/{dom['id']}/verify", headers=admin).json()
    if verified.get("status") != "verified":
        raise SystemExit(f"FALHA: domínio não verificado: {verified}")

    # Domínio da Lab B (não verificado): o alvo do ataque entre organizações.
    other_dom = c.post(
        f"/v1/orgs/{other}/domains", json={"name": "example.org"}, headers=auth("admin-b")
    )
    other_dom.raise_for_status()

    hook = c.post(
        f"/v1/orgs/{org}/alerts",
        json={"kind": "webhook", "target": "https://recetor.lab.invalid/p?c=1", "min_tier": "P4"},
        headers=admin,
    )
    hook.raise_for_status()

    scan = c.post(
        f"/v1/orgs/{org}/scans",
        json={"domain_id": dom["id"], "hostnames": ["alvo.example.com"]},
        headers=admin,
    )
    scan.raise_for_status()
    state = wait_scan(c, org, scan.json())
    if state["status"] != "done":
        raise SystemExit(f"FALHA: scan de preparação: {state}")
    findings = c.get(f"/v1/orgs/{org}/findings", headers=admin).json()
    if not findings:
        raise SystemExit("FALHA: scan de preparação sem achados")

    ids = {
        "org_id": org,
        "other_org_id": other,
        "domain_id": dom["id"],
        "other_domain_id": other_dom.json()["id"],
        "scan_id": state["id"],
        "finding_id": findings[0]["id"],
        "channel_id": hook.json()["id"],
    }
    path = LAB / "ataques.json"
    path.write_text(json.dumps(ids, indent=2))
    path.chmod(0o644)
    print("ok    dados de preparação:", json.dumps(ids))
    return 0


if __name__ == "__main__":
    sys.exit(main())
