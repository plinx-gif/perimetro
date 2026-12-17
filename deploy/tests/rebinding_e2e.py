"""DNS rebinding de ponta a ponta, com um servidor DNS atacante real (lab/rebind_dns.py).

O domínio example.com está verificado na Lab A (seed_lab.py). O atacante controla o DNS
das subzonas rb.example.com e rbx.example.com e muda o IP quando quer, com TTL 0. Cada
caso prova uma camada diferente, na stack real (resolver, orquestrador, workers, egress):

1. resolver: nome em rbx.example.com que aponta para 169.254.169.254 (metadados de
   nuvem) -> o Unbound remove a resposta privada; o planeador não tem alvo.
2. planeador: nome em rb.example.com (respostas privadas aceites, como o alvo do lab)
   que aponta para a BD na zona core -> fora das redes do laboratório, sem alvo.
3. worker: o nome aponta para o alvo do lab no planeamento e muda para o resolver da
   zona de scan depois do plano assinado e antes da execução (workers em pausa) -> cada
   worker revalida o DNS e recusa tocar no alvo ("DNS mudou desde o plano").

A 4.ª camada (nftables só deixa passar o par worker/IP do plano, mesmo a um worker
comprometido que ignore a revalidação) é provada por compromised_worker.sh.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 - docker compose com argumentos fixos
import sys
import time
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_e2e import API, auth, compose, container_ip
from lab_support import LAB, set_rebind_ip

WORKERS = ("worker-ports", "worker-web", "worker-vuln")
LAB_TARGET = "172.31.250.100"
SCAN_RESOLVER = "172.31.250.53"
failures: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FALHA ") + what, flush=True)
    if not cond:
        failures.append(what)


def request_scan(c: httpx.Client, ids: dict[str, str], hostname: str) -> dict[str, Any]:
    deadline = time.monotonic() + 300
    while True:  # um scan ativo por domínio: espera que o anterior acabe
        r = c.post(
            f"/v1/orgs/{ids['org_id']}/scans",
            json={"domain_id": ids["domain_id"], "hostnames": [hostname]},
            headers=auth("admin-a"),
        )
        if r.status_code != 409 or time.monotonic() > deadline:
            break
        time.sleep(5)
    r.raise_for_status()
    return dict(r.json())


def wait(c: httpx.Client, org: str, scan_id: str, until: tuple[str, ...]) -> dict[str, Any]:
    deadline = time.monotonic() + 600
    state: dict[str, Any] = {}
    while time.monotonic() < deadline:
        state = c.get(f"/v1/orgs/{org}/scans/{scan_id}", headers=auth("admin-a")).json()
        if state["status"] in until:
            break
        time.sleep(3)
    return state


def rebind_queries() -> list[str]:
    out = compose("logs", "--no-color", "--no-log-prefix", "lab-rebind")
    return [line for line in out.splitlines() if line.startswith("DNS ")]


RESOLVE = """
import socket, sys
try:
    print(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET)}))
except socket.gaierror:
    print("sem resposta")
"""


def resolve_in_scan_zone(name: str) -> str:
    """Resolve pelo resolver da zona de scan, como um worker."""
    return compose("exec", "-T", "worker-vuln", "python", "-I", "-c", RESOLVE, name).strip()


def planning_refused(c: httpx.Client, ids: dict[str, str], name: str, ip: str, what: str) -> None:
    set_rebind_ip(ip)
    scan = request_scan(c, ids, name)
    state = wait(c, ids["org_id"], scan["id"], ("done", "failed"))
    print(f"      {name} -> {ip}: {state['status']} ({state.get('reason')})")
    check(
        state["status"] == "failed" and "nenhum alvo autorizado" in str(state.get("reason")),
        f"{what}: sem alvo, o scan não chega aos workers",
    )


def main() -> int:
    ids = json.loads((LAB / "ataques.json").read_text())
    c = httpx.Client(base_url=API, timeout=30)

    # 1. Resolver: resposta privada removida (rbx não tem exceção de laboratório).
    planning_refused(
        c, ids, "meta.rbx.example.com", "169.254.169.254", "resolver remove 169.254.169.254"
    )
    check(
        any("meta.rbx.example.com tipo=1 -> 169.254.169.254" in q for q in rebind_queries()),
        "o servidor atacante respondeu 169.254.169.254 (stub-zone)",
    )
    seen = resolve_in_scan_zone("meta.rbx.example.com")
    check(seen == "sem resposta", f"o resolver da zona de scan não entrega a resposta ({seen})")
    # 2. Planeador: IP privado aceite pelo resolver (rb), mas fora das redes do lab.
    db_ip = container_ip("postgres", "_core")
    planning_refused(c, ids, "bd.rb.example.com", db_ip, f"planeador recusa a BD ({db_ip})")
    seen = resolve_in_scan_zone("bd.rb.example.com")
    check(db_ip in seen, f"aqui o resolver entregou o IP: foi o planeador que travou ({seen})")

    # 3. Worker: o DNS muda entre o plano assinado e a execução.
    set_rebind_ip(LAB_TARGET)
    compose("pause", *WORKERS)
    try:
        scan = request_scan(c, ids, "troca.rb.example.com")
        state = wait(c, ids["org_id"], scan["id"], ("running", "done", "failed"))
        check(state["status"] == "running", f"plano assinado com {LAB_TARGET} ({state['status']})")
        time.sleep(3)
        set_rebind_ip(SCAN_RESOLVER)  # o atacante muda o DNS
    finally:
        compose("unpause", *WORKERS)
    state = wait(c, ids["org_id"], scan["id"], ("done", "failed"))
    steps = state.get("steps", [])
    print(f"      passos: {steps}")
    check(
        bool(steps) and all("rebinding" in s.get("reason", "") for s in steps),
        "cada worker revalidou o DNS e recusou o alvo (DNS mudou desde o plano)",
    )
    findings = c.get(f"/v1/orgs/{ids['org_id']}/findings?limit=500", headers=auth("admin-a")).json()
    check(
        not any(f["hostname"] == "troca.rb.example.com" for f in findings),
        "nenhum achado do nome trocado (nada foi analisado)",
    )

    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as exc:
        print(f"FALHA comando: {exc.cmd} {exc.stderr}")
        sys.exit(1)
