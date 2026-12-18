"""Teste ponta a ponta da zona de scan, executado no anfitrião (precisa de root: nft).

Orquestrador simulado: assina um plano com a chave de ./secrets, envia-o pelo broker,
e verifica que (1) o controlador de egress abriu o nftables só para os IP do plano, com
expiração; (2) o worker de portas recebeu o passo, revalidou o alvo e devolveu um
relatório; (3) um plano forjado não abre o egress.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path

import redis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from perimetro.core import manifest as m
from perimetro.core.netpolicy import AuthorizationState
from perimetro.core.queue import (
    ACK_PREFIX,
    EGRESS_QUEUE,
    RESULTS_QUEUE,
    EgressMessage,
    ResultMessage,
    decode,
    encode,
)
from perimetro.core.reliable import ReliableQueue
from perimetro.orchestrator.dispatch import dispatch
from perimetro.orchestrator.planner import PlannedJob

SECRETS = Path(__file__).resolve().parents[2] / "secrets"
IP = "81.92.200.10"


def nft_set(name: str) -> str:
    return subprocess.run(
        ["nft", "list", "set", "inet", "perimetro_scan", name],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def main() -> int:
    raw = load_pem_private_key((SECRETS / "signing-orq-1.pem").read_bytes(), password=None)
    assert isinstance(raw, Ed25519PrivateKey)
    key = m.SigningKey("orq-1", raw)
    client = redis.Redis(
        host="172.31.252.10",
        port=6379,
        username="orchestrator",
        password=(SECRETS / "broker_orchestrator.txt").read_text().strip(),
        socket_timeout=10,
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
    job = uuid.uuid4()
    target = m.Target(
        hostname="www.exemplo.pt", ip=IP, state=AuthorizationState.ACTIVE, tools=(m.Tool.NMAP,)
    )
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(job),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        targets=[target],
        ttl=timedelta(minutes=10),
    )
    planned = PlannedJob(
        token=m.sign(manifest, key),
        targets=manifest.targets,
        skipped=(),
        expires_at=manifest.expires_at,
    )

    # Plano forjado (outra chave, mesmo key_id): não pode abrir o egress.
    forged_manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(uuid.uuid4()),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        targets=[
            m.Target(
                hostname="www.exemplo.pt",
                ip="81.92.200.66",
                state=AuthorizationState.ACTIVE,
                tools=(m.Tool.NMAP,),
            )
        ],
    )
    forged = m.sign(forged_manifest, m.SigningKey("orq-1", Ed25519PrivateKey.generate()))
    client.rpush(EGRESS_QUEUE, encode(EgressMessage(token=forged)))

    sent = dispatch(client, planned, job, ack_timeout=20)
    print("passos enviados:", [t.value for t in sent])
    allowed = nft_set("allowed_v4")
    print(allowed)
    ok = True
    # O plano só tem nmap: o par tem de ser (worker-ports, alvo) e de mais nenhum worker.
    if f"172.31.250.11 . {IP}" not in allowed or "expires" not in allowed:
        print("FALHA: o par (worker-ports, alvo) não está na allowlist com expiração")
        ok = False
    if any(f"{w} . {IP}" in allowed for w in ("172.31.250.12", "172.31.250.13")):
        print("FALHA: o egress abriu para um worker que o plano não usa")
        ok = False
    if "81.92.200.66" in allowed:
        print("FALHA: plano forjado abriu o egress")
        ok = False
    if client.exists(f"{ACK_PREFIX}{forged_manifest.job_id}"):
        print("FALHA: plano forjado foi confirmado")
        ok = False

    item = ReliableQueue(results, RESULTS_QUEUE, "teste-e2e").take(timeout=30)
    if item is None:
        print("FALHA: o worker não devolveu relatório")
        return 1
    ReliableQueue(results, RESULTS_QUEUE, "teste-e2e").done(item)
    report = decode(item, ResultMessage)
    print("relatório:", report.model_dump(exclude={"outcomes": {"__all__": {"stdout_b64"}}}))
    if report.job_id != str(job) or len(report.outcomes) != 1:
        print("FALHA: relatório inesperado")
        ok = False
    # Sem DNS público para www.exemplo.pt neste ambiente, a revalidação tem de recusar o
    # alvo (fail closed) ou a ferramenta tem de estar ausente nesta imagem de teste.
    outcome = report.outcomes[0]
    if outcome.ran:
        print("FALHA: o worker executou sem revalidar o alvo")
        ok = False
    print("motivo do worker:", outcome.reason)

    # Limite global por IP: um segundo plano (outra organização) para o mesmo IP ativo
    # nas 24 h seguintes não abre o egress para esse IP.
    job2 = uuid.uuid4()
    manifest2 = m.build_manifest(
        key_id="orq-1",
        job_id=str(job2),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        targets=[target],
        ttl=timedelta(minutes=10),
    )
    planned2 = PlannedJob(
        token=m.sign(manifest2, key),
        targets=manifest2.targets,
        skipped=(),
        expires_at=manifest2.expires_at,
    )
    dispatch(client, planned2, job2, ack_timeout=20)
    ack = json.loads(client.get(f"{ACK_PREFIX}{job2}") or b"{}")
    print("confirmação do 2.º plano:", ack)
    if ack.get("refused_cooldown") != [IP]:
        print("FALHA: o limite de 1 scan ativo por IP em 24 h não foi aplicado")
        ok = False

    # Kill switch: revogar o primeiro plano retira o IP da allowlist.
    client.rpush(EGRESS_QUEUE, encode(EgressMessage(token=planned.token, action="revoke")))
    for _ in range(50):
        if IP not in nft_set("allowed_v4"):
            break
        time.sleep(0.2)
    else:
        print("FALHA: a revogação não retirou o IP da allowlist")
        ok = False
    print("allowlist depois da revogação:", nft_set("allowed_v4").strip().splitlines()[-2:])
    return 0 if ok else 1


if __name__ == "__main__":
    time.sleep(1)
    sys.exit(main())
