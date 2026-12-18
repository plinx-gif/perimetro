"""Scan real ao laboratório, ponta a ponta, executado no anfitrião (root: nftables).

Fluxo de produção completo, só com o alvo e o resolver do laboratório:
TXT verificado no resolver da zona de scan -> planeador (modo lab) -> plano assinado ->
egress abre só o IP do lab -> nmap, httpx e nuclei reais nos três workers -> relatórios.

Exige: porta 443 aberta (nmap), HTTP 200 (httpx), achado git-config (nuclei), e que o
alvo fique inacessível ao worker antes do plano e depois da revogação. Corre duas vezes:
alvo.example.com (só A) e alvo6.example.com (só AAAA, ADR 0042), o mesmo contentor.
"""

from __future__ import annotations

import base64
import ipaddress
import subprocess
import sys
import time
import uuid
from pathlib import Path

import redis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from perimetro.core import manifest as m
from perimetro.core.netpolicy import AuthorizationState, ScopePolicy
from perimetro.core.queue import (
    EGRESS_QUEUE,
    RESULTS_QUEUE,
    EgressMessage,
    ResultMessage,
    decode,
    encode,
)
from perimetro.core.reliable import ReliableQueue
from perimetro.core.verification import DnsTxtLookup, VerificationChallenge
from perimetro.orchestrator.dispatch import dispatch
from perimetro.orchestrator.planner import plan_job
from perimetro.orchestrator.resolution import DnsResolver
from perimetro.scanners.jsonl_parsers import (
    ExposedSecret,
    ExposedSourceMap,
    parse_httpx,
    parse_jsscan,
    parse_nuclei,
)
from perimetro.scanners.nmap_parser import parse_nmap_xml

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "secrets"
RESOLVER = "172.31.250.53"
LAB_IP = "172.31.250.100"
LAB_IP6 = "fd7a:5c2e:91b4:250::100"
# Token público do TXT do lab (deploy/lab/unbound-lab.conf); só vale no resolver do lab.
LAB_TOKEN = "laboratorio-perimetro-nao-e-segredo"  # noqa: S105
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "lab/compose.lab.yaml"]


def worker_reaches_lab(ip: str) -> bool:
    reach = (
        "import socket,sys\n"
        "try:\n"
        f" socket.create_connection(('{ip}',443),timeout=4).close(); print('aberto')\n"
        "except OSError as e: print('fechado', type(e).__name__)\n"
    )
    out = subprocess.run(
        [
            *COMPOSE,
            # exec no worker em execução: só o IP fixo dele está em workers_v4.
            "exec",
            "-T",
            "worker-web",
            "python",
            "-I",
            "-c",
            reach,
        ],
        cwd=ROOT / "deploy",
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout.strip()
    print(f"worker -> alvo do lab ({ip}):", out)
    return out == "aberto"


def outcome_stdout(report: ResultMessage) -> bytes:
    assert len(report.outcomes) == 1, report
    o = report.outcomes[0]
    if not o.ran or o.returncode != 0 or o.stdout_b64 is None:
        raise AssertionError(f"{report.tool.value} falhou: {o.reason} rc={o.returncode}")
    return base64.b64decode(o.stdout_b64)


# Os mesmos parsers que o processador usa: o CI valida-os contra saída real.
def check_nmap(raw: bytes, ip: str) -> bool:
    services = parse_nmap_xml(raw, frozenset({ip}))
    open_ports = sorted(str(s.port) for s in services if s.state == "open")
    print("nmap: portas abertas", open_ports)
    return "443" in open_ports


def check_httpx(raw: bytes, ip: str) -> bool:
    rows = parse_httpx(raw, ip)
    print("httpx:", [(r.status_code, r.title, r.webserver) for r in rows])
    return any(r.status_code == 200 for r in rows)


def check_nuclei(raw: bytes, ip: str) -> bool:
    matches = parse_nuclei(raw, ip)
    print("nuclei:", sorted({(x.template_id, x.severity) for x in matches}))
    return any(x.template_id == "git-config" for x in matches)


def check_jsscan(raw: bytes, ip: str) -> bool:
    del ip  # o jsscan devolve achados por URL, sem IP
    items = parse_jsscan(raw)
    print("jsscan:", items)
    secret = any(isinstance(x, ExposedSecret) and x.rule == "stripe" for x in items)
    source_map = any(isinstance(x, ExposedSourceMap) and x.has_code for x in items)
    return secret and source_map and b"sk_live_" + b"lab" not in raw


def scan_lab(
    client: redis.Redis, results: redis.Redis, key: m.SigningKey, hostname: str, ip: str
) -> bool:
    ok = True
    if worker_reaches_lab(ip):
        print("FALHA: o alvo do lab está acessível sem plano")
        ok = False

    policy = ScopePolicy(
        verified_scope="example.com",
        lab_mode=True,
        lab_networks=(ipaddress.ip_network(LAB_IP), ipaddress.ip_network(LAB_IP6)),
    )
    challenge = VerificationChallenge(domain="example.com", token=LAB_TOKEN)
    job = uuid.uuid4()
    planned = plan_job(
        policy=policy,
        challenge=challenge,
        txt_lookup=DnsTxtLookup(nameservers=[RESOLVER]),
        hostnames=[hostname],
        resolver=DnsResolver([RESOLVER]),
        key=key,
        job_id=job,
        org_id=uuid.uuid4(),
        parameters=m.ScanParameters(top_ports=100, nuclei_tags=("exposure", "misconfig", "tech")),
    )
    assert planned is not None, "o planeador não autorizou o alvo do lab"
    print(
        "alvos:",
        [(t.hostname, t.ip, t.state.value, [x.value for x in t.tools]) for t in planned.targets],
    )
    target = planned.targets[0]
    if target.ip != ip or target.state is not AuthorizationState.ACTIVE:
        print("FALHA: plano inesperado")
        return False

    sent = dispatch(client, planned, job, ack_timeout=30)
    print("passos enviados:", [t.value for t in sent])

    checks = {
        m.Tool.NMAP: check_nmap,
        m.Tool.HTTPX: check_httpx,
        m.Tool.NUCLEI: check_nuclei,
        m.Tool.JSSCAN: check_jsscan,
    }
    pending = set(sent)
    deadline = time.monotonic() + 20 * 60
    while pending and time.monotonic() < deadline:
        item = ReliableQueue(results, RESULTS_QUEUE, "teste-e2e").take(timeout=30)
        if item is None:
            continue
        ReliableQueue(results, RESULTS_QUEUE, "teste-e2e").done(item)
        report = decode(item, ResultMessage)
        if report.job_id != str(job):
            continue
        pending.discard(report.tool)
        try:
            passed = checks[report.tool](outcome_stdout(report), ip)
        except AssertionError as exc:
            print("FALHA:", exc)
            passed = False
        if not passed:
            print(f"FALHA: resultado de {report.tool.value} não tem o esperado")
            ok = False
    if pending:
        print("FALHA: sem relatório de", sorted(t.value for t in pending))
        ok = False

    # Kill switch: depois da revogação, o alvo volta a ficar inacessível ao worker.
    client.rpush(EGRESS_QUEUE, encode(EgressMessage(token=planned.token, action="revoke")))
    time.sleep(2)
    if worker_reaches_lab(ip):
        print("FALHA: o alvo do lab continua acessível depois da revogação")
        ok = False
    return ok


def main() -> int:
    raw = load_pem_private_key((SECRETS / "signing-orq-1.pem").read_bytes(), password=None)
    assert isinstance(raw, Ed25519PrivateKey)
    key = m.SigningKey("orq-1", raw)
    client = redis.Redis(
        host="172.31.252.10",
        port=6379,
        username="orchestrator",
        password=(SECRETS / "broker_orchestrator.txt").read_text().strip(),
        socket_timeout=30,
        driver_info=None,
    )
    # Os resultados só são lidos pelo papel do processador (ACL do broker).
    results = redis.Redis(
        host="172.31.252.10",
        port=6379,
        username="processor",
        password=(SECRETS / "broker_processor.txt").read_text().strip(),
        socket_timeout=60,
        driver_info=None,
    )
    ok = True
    for hostname, ip in (("alvo.example.com", LAB_IP), ("alvo6.example.com", LAB_IP6)):
        print(f"--- {hostname} ({ip})")
        ok = scan_lab(client, results, key, hostname, ip) and ok
    print("RESULTADO:", "OK" if ok else "FALHA")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
