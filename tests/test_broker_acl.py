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

import pytest
import redis

from perimetro.core.manifest import Target, Tool
from perimetro.core.netpolicy import AuthorizationState as S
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
    assert ports.blpop(["perimetro:q:ports"], timeout=1) is None
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.blpop(["perimetro:q:vuln"], timeout=1)
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.blpop(["perimetro:results"], timeout=1)  # não lê resultados de outros
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.rpush("perimetro:q:egress", b"plano forjado")  # não fala com o egress
    with pytest.raises(redis.exceptions.NoPermissionError):
        ports.set("perimetro:egress:ack:x", "1")  # não forja confirmações de egress
    assert ports.rpush("perimetro:results", b"{}")
    assert client(broker, "worker-vuln").blpop(["perimetro:q:vuln"], timeout=1) is not None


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
    assert client(broker, "worker-ports").blpop(["perimetro:q:ports"], timeout=1) is not None
    assert client(broker, "worker-web").blpop(["perimetro:q:web"], timeout=1) is not None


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
    assert proc.blpop(["perimetro:results"], timeout=1) is not None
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
