"""ACL do broker de scan, contra um redis-server real (saltado se não existir)."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import redis

from perimetro.core.manifest import Target, Tool
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.core.reliable import ReliableQueue
from perimetro.orchestrator.dispatch import DispatchError, dispatch
from perimetro.orchestrator.planner import PlannedJob

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def broker(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[int, Path]]:
    server = shutil.which("redis-server")
    if server is None:
        if os.environ.get("PERIMETRO_REQUIRE_REDIS") == "1":
            pytest.fail("PERIMETRO_REQUIRE_REDIS=1 mas redis-server não está instalado")
        pytest.skip("redis-server indisponível")
    secrets_dir = tmp_path_factory.mktemp("secrets")
    subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "deploy/scripts/init_secrets.py"), str(secrets_dir)],
        check=True,
        capture_output=True,
    )
    port = _free_port()
    proc = subprocess.Popen(  # noqa: S603
        [
            server,
            "--port",
            str(port),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--aclfile",
            str(secrets_dir / "scan-broker.acl"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        if proc.poll() is not None:
            pytest.fail("redis-server terminou (ACL inválida?)")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                break
        except OSError:
            time.sleep(0.1)
    yield port, secrets_dir
    proc.terminate()
    proc.wait(timeout=5)


def client(broker: tuple[int, Path], role: str) -> redis.Redis:
    port, secrets_dir = broker
    password = (secrets_dir / f"broker_{role}.txt").read_text().strip()
    return redis.Redis(
        port=port,
        username=role,
        password=password,
        driver_info=None,
        socket_timeout=5,
    )


def take(c: redis.Redis, queue: str, consumer: str) -> bytes | None:
    """Como os consumidores reais (ADR 0050): da fila para a lista em curso."""
    return ReliableQueue(c, queue, consumer).take(timeout=1)


def test_default_user_is_disabled(broker: tuple[int, Path]) -> None:
    with pytest.raises((redis.AuthenticationError, redis.ResponseError)):
        redis.Redis(port=broker[0], socket_timeout=5).ping()


def test_wrong_password_is_rejected(broker: tuple[int, Path]) -> None:
    with pytest.raises(redis.AuthenticationError):
        redis.Redis(port=broker[0], username="worker-ports", password="x", socket_timeout=5).ping()


@pytest.mark.parametrize(
    "role", ["orchestrator", "processor", "egress", "worker-ports", "worker-web", "worker-vuln"]
)
def test_no_role_has_admin_commands(broker: tuple[int, Path], role: str) -> None:
    c = client(broker, role)
    assert c.ping()
    for cmd in (
        ("CONFIG", "GET", "*"),
        ("KEYS", "*"),
        ("FLUSHALL",),
        ("DEBUG", "SLEEP", "0"),
        ("EVAL", "return 1", "0"),
        ("MONITOR",),
        ("ACL", "LIST"),
        ("SUBSCRIBE", "x"),
        ("MODULE", "LIST"),
        ("SHUTDOWN",),
    ):
        # NOPERM da ACL; o DEBUG é recusado antes disso pela configuração do servidor.
        with pytest.raises(redis.exceptions.ResponseError, match=r"(?i)permission|not allowed"):
            c.execute_command(*cmd)


def test_worker_only_reads_its_own_queue(broker: tuple[int, Path]) -> None:
    orch = client(broker, "orchestrator")
    orch.rpush("perimetro:q:vuln", b"x")
    ports = client(broker, "worker-ports")
    assert take(ports, "perimetro:q:ports", "worker-ports") is None
    with pytest.raises(redis.exceptions.NoPermissionError):
        take(ports, "perimetro:q:vuln", "worker-ports")
    with pytest.raises(redis.exceptions.NoPermissionError):
        take(ports, "perimetro:results", "worker-ports")  # não lê resultados de outros
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.blpop(["perimetro:q:ports"], timeout=1)  # só a forma durável
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.rpush("perimetro:q:egress", b"plano forjado")  # não fala com o egress
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.set("perimetro:egress:ack:x", "1")  # não forja confirmações de egress
    assert ports.rpush("perimetro:results", b"{}")
    assert take(client(broker, "worker-vuln"), "perimetro:q:vuln", "worker-vuln") is not None


def test_egress_role_is_narrow(broker: tuple[int, Path]) -> None:
    eg = client(broker, "egress")
    with pytest.raises(redis.exceptions.NoPermissionError):
        eg.rpush("perimetro:q:ports", b"x")
    with pytest.raises(redis.exceptions.NoPermissionError):
        eg.blpop(["perimetro:results"], timeout=1)
    assert eg.set("perimetro:egress:ack:teste", "1", ex=5)


def _planned() -> PlannedJob:
    target = Target(
        hostname="www.exemplo.pt", ip="81.92.200.10", state=S.ACTIVE, tools=(Tool.NMAP, Tool.HTTPX)
    )
    return PlannedJob(token="orq-1.e30.e30", targets=(target,), skipped=(), expires_at=0)


def test_dispatch_waits_for_egress_ack(broker: tuple[int, Path]) -> None:
    orch = client(broker, "orchestrator")
    eg = client(broker, "egress")
    job = uuid.uuid4()
    with pytest.raises(DispatchError):
        dispatch(orch, _planned(), job, ack_timeout=0.3)
    assert orch.exists("perimetro:q:ports") == 0  # nada enviado sem confirmação
    assert eg.blpop(["perimetro:q:egress"], timeout=1) is not None
    eg.set(f"perimetro:egress:ack:{job}", "1", ex=60)
    assert dispatch(orch, _planned(), job) == [Tool.NMAP, Tool.HTTPX]
    assert take(client(broker, "worker-ports"), "perimetro:q:ports", "worker-ports") is not None
    assert take(client(broker, "worker-web"), "perimetro:q:web", "worker-web") is not None


def test_revocation_keys(broker: tuple[int, Path]) -> None:
    eg = client(broker, "egress")
    assert eg.set("perimetro:revoked:abc", "1", ex=60)
    w = client(broker, "worker-vuln")
    assert w.exists("perimetro:revoked:abc") == 1
    with pytest.raises(redis.exceptions.NoPermissionError):
        w.set("perimetro:revoked:outro", "1")  # um worker não revoga planos
    with pytest.raises(redis.exceptions.NoPermissionError):
        w.set("perimetro:cooldown:x", "1", nx=True, ex=60)  # nem pré-ocupa o limite por IP
    assert eg.set("perimetro:cooldown:x", "1", nx=True, ex=60)


def test_processor_only_consumes_results(broker: tuple[int, Path]) -> None:
    proc = client(broker, "processor")
    client(broker, "worker-web").rpush("perimetro:results", b"{}")
    assert take(proc, "perimetro:results", "processor") is not None
    for queue in ("perimetro:q:egress", "perimetro:q:ports"):
        with pytest.raises(redis.exceptions.NoPermissionError):
            proc.rpush(queue, b"x")  # não despacha nem abre egress
    with pytest.raises(redis.exceptions.NoPermissionError):
        proc.rpush("perimetro:results", b"x")  # não forja resultados
    with pytest.raises(redis.exceptions.NoPermissionError):
        proc.get("perimetro:egress:ack:x")


def test_orchestrator_no_longer_reads_results(broker: tuple[int, Path]) -> None:
    with pytest.raises(redis.exceptions.NoPermissionError):
        client(broker, "orchestrator").blpop(["perimetro:results"], timeout=1)


def test_in_flight_lists_are_private(broker: tuple[int, Path]) -> None:
    """O que está numa lista em curso é retomado sem nova verificação de replay, por isso
    só o próprio consumidor lá escreve (ADR 0050)."""
    orch = client(broker, "orchestrator")
    for key in ("perimetro:em-curso:q:ports:worker-ports", "perimetro:em-curso:results:processor"):
        with pytest.raises(redis.exceptions.NoPermissionError):
            orch.rpush(key, b"passo forjado")
    web = client(broker, "worker-web")
    with pytest.raises(redis.exceptions.NoPermissionError):
        web.lrange("perimetro:em-curso:q:ports:worker-ports", 0, -1)
    with pytest.raises(redis.exceptions.NoPermissionError):
        web.rpush("perimetro:em-curso:q:web:worker-web", b"x")  # nem na sua: só BLMOVE
    with pytest.raises(redis.exceptions.NoPermissionError):
        web.rpush("perimetro:q:web", b"x")  # o RPUSH é só para os resultados
    proc = client(broker, "processor")
    with pytest.raises(redis.exceptions.NoPermissionError):
        proc.lrange("perimetro:em-curso:q:web:worker-web", 0, -1)


def test_consumer_killed_mid_way_gets_the_message_back(broker: tuple[int, Path]) -> None:
    """Um worker morre depois de retirar a mensagem e antes de a tratar: o processo
    seguinte encontra-a na lista em curso; uma tratada não volta."""
    vuln = client(broker, "worker-vuln")
    while vuln.blmove("perimetro:q:vuln", "perimetro:em-curso:q:vuln:lixo", 0.1) is not None:
        pass  # restos de outros testes
    orch = client(broker, "orchestrator")
    orch.rpush("perimetro:q:vuln", b"passo-1", b"passo-2")
    first = ReliableQueue(vuln, "perimetro:q:vuln", "teste-morte")
    assert first.take(timeout=1) == b"passo-1"
    del first  # morreu sem done()
    second = ReliableQueue(client(broker, "worker-vuln"), "perimetro:q:vuln", "teste-morte")
    assert second.pending() == [b"passo-1"]
    second.done(b"passo-1")
    assert second.take(timeout=1) == b"passo-2"
    second.done(b"passo-2")
    assert second.pending() == []
    assert second.take(timeout=0.2) is None


def test_processor_gives_back_what_it_cannot_handle(broker: tuple[int, Path]) -> None:
    proc = client(broker, "processor")
    while proc.blmove("perimetro:results", "perimetro:em-curso:results:lixo", 0.1) is not None:
        pass  # restos de outros testes
    client(broker, "worker-web").rpush("perimetro:results", b"r1", b"r2")
    q = ReliableQueue(proc, "perimetro:results", "teste-devolve")
    assert q.take(timeout=1) == b"r1"
    assert q.give_back() == 1  # BD em baixo: volta à cabeça, pela mesma ordem
    assert q.pending() == []
    assert q.take(timeout=1) == b"r1"
    q.done(b"r1")
    assert q.take(timeout=1) == b"r2"
    q.done(b"r2")


def test_worker_killed_mid_step_resumes_it_and_nobody_else_can(
    broker: tuple[int, Path],
) -> None:
    """Fila durável de ponta a ponta com o worker real (ADR 0050): o processo morre a
    meio do nmap; o seguinte, com o mesmo nome, retoma o passo e entrega o resultado. O
    mesmo passo reenviado a outro consumidor continua a ser recusado (replay)."""
    from datetime import UTC, datetime

    from perimetro.core.queue import ResultMessage, StepMessage, decode, encode
    from perimetro.orchestrator.planner import plan_job
    from perimetro.worker.execute import WorkerRole
    from perimetro.worker.service import serve

    from .test_scan_zone import (
        CHALLENGE,
        KEY,
        KEYRING,
        OWNED,
        POLICY,
        TXT_OK,
        FakeResolver,
        RecordingRunner,
    )

    ports = client(broker, "worker-ports")
    proc = client(broker, "processor")
    for c, queue in ((ports, "perimetro:q:ports"), (proc, "perimetro:results")):
        while c.blmove(queue, f"perimetro:em-curso:{queue[10:]}:lixo", 0.1) is not None:
            pass  # restos de outros testes
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    job = uuid.uuid4()
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=["www.exemplo.pt"],
        resolver=resolver,
        key=KEY,
        job_id=job,
        org_id=uuid.uuid4(),
        now=datetime.now(UTC),
    )
    assert planned is not None
    step = encode(StepMessage(token=planned.token, tool=Tool.NMAP))
    client(broker, "orchestrator").rpush("perimetro:q:ports", step)

    def killed(_command: object) -> object:
        raise KeyboardInterrupt  # SIGKILL/OOM a meio do nmap

    common: dict[str, Any] = {
        "role": WorkerRole.PORTS,
        "keyring": KEYRING,
        "resolver": resolver,
        "wait": 0.5,
    }
    with pytest.raises(KeyboardInterrupt):
        serve(ports, runner=killed, consumer="teste-kill", idle_polls=1, **common)
    results = ReliableQueue(proc, "perimetro:results", "teste-kill")
    assert results.take(timeout=0.2) is None  # nada entregue

    runner = RecordingRunner()
    assert serve(ports, runner=runner, consumer="teste-kill", idle_polls=1, **common) == 1
    assert len(runner.commands) == 1
    raw = results.take(timeout=1)
    assert raw is not None
    assert decode(raw, ResultMessage).job_id == str(job)
    results.done(raw)
    assert ReliableQueue(ports, "perimetro:q:ports", "teste-kill").pending() == []

    # O orquestrador (ou um atacante com acesso à fila) reenvia o mesmo passo.
    client(broker, "orchestrator").rpush("perimetro:q:ports", step)
    other = RecordingRunner()
    assert serve(ports, runner=other, consumer="outro", idle_polls=1, **common) == 1
    assert other.commands == []
    assert results.take(timeout=0.2) is None
