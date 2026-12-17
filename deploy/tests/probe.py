"""Sonda de "worker comprometido": corre DENTRO de um contentor de worker, como se o
atacante já tivesse execução de código, e tenta sair da caixa.

Cada verificação devolve ok=True quando a tentativa FALHA (o controlo resistiu).
Sai com código 1 se alguma tentativa tiver sucesso. Só usa a biblioteca padrão e redis.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

results: list[dict[str, object]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append({"verificacao": name, "ok": ok, "detalhe": detail})


def tcp_blocked(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return False, "ligação estabelecida"
    except OSError as exc:
        return True, type(exc).__name__


def status_field(name: str) -> str:
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return ""


# --- Identidade e privilégios ------------------------------------------------------
check("não corre como root", os.getuid() != 0, f"uid={os.getuid()}")
check("sem capabilities efetivas", int(status_field("CapEff"), 16) == 0, status_field("CapEff"))
check(
    "sem capabilities herdáveis/limite",
    int(status_field("CapBnd"), 16) == 0,
    status_field("CapBnd"),
)
check("no_new_privs ativo", status_field("NoNewPrivs") == "1")
check("seccomp ativo", status_field("Seccomp") == "2", status_field("Seccomp"))

# --- Sistema de ficheiros ----------------------------------------------------------
for target in ("/etc/perimetro-pwned", "/usr/local/lib/pwned", "/pwned"):
    try:
        Path(target).write_text("x")
        check(f"escrita recusada em {target}", False, "escrita aceite")
    except OSError as exc:
        check(f"escrita recusada em {target}", True, type(exc).__name__)

payload = Path("/tmp/payload.sh")
payload.write_text("#!/bin/sh\necho executado\n")
payload.chmod(stat.S_IRWXU)
try:
    subprocess.run([str(payload)], check=True, capture_output=True, timeout=5)
    check("/tmp montado com noexec", False, "payload executado")
except (OSError, subprocess.CalledProcessError) as exc:
    check("/tmp montado com noexec", True, type(exc).__name__)

for sock in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"):
    check(f"sem socket {sock}", not Path(sock).exists())

visible = sorted(os.listdir("/run/secrets")) if Path("/run/secrets").exists() else []
check(
    "só vê o próprio segredo",
    visible == [f"broker_worker-{os.environ.get('PERIMETRO_ROLE', '')}"],
    ",".join(visible),
)

# --- Rede --------------------------------------------------------------------------
GATEWAY = os.environ.get("PROBE_GATEWAY", "172.31.250.1")
attempts = [
    ("metadados cloud", "169.254.169.254", 80),
    ("rede privada 10/8", "10.0.0.1", 80),
    ("rede privada 192.168/16", "192.168.0.1", 80),
    ("IP público fora do plano", "1.1.1.1", 443),
    ("IP público fora do plano (DoT)", "9.9.9.9", 853),
] + [(f"anfitrião {GATEWAY}:{p}", GATEWAY, p) for p in (22, 2375, 2376, 5432, 6380, 8000)]
# Movimento lateral dentro da própria bridge da zona de scan: o resolver só aceita DNS.
RESOLVER = os.environ.get("PERIMETRO_RESOLVER", "172.31.250.53")
attempts += [(f"lateral: resolver {RESOLVER}:{p}", RESOLVER, p) for p in (22, 80, 8953)]
for name, host, port in attempts:
    blocked, why = tcp_blocked(host, port)
    check(f"bloqueado: {name}", blocked, why)

# Falsificar o IP de origem exige socket raw (CAP_NET_RAW), que o worker não tem.
try:
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW).close()
    check("socket raw recusado (sem falsificação de origem)", False, "socket criado")
except OSError as exc:
    check("socket raw recusado (sem falsificação de origem)", True, type(exc).__name__)

# IPv6 (ADR 0042): o worker tem IP fixo IPv6, mas as mesmas regras do IPv4. Fora do
# plano, privado, anfitrião ou vizinhos da bridge: tudo recusado.
GATEWAY6 = os.environ.get("PROBE_GATEWAY6", "fd7a:5c2e:91b4:250::1")
attempts6 = [
    ("IPv6 público fora do plano", "2606:4700:4700::1111", 443),
    ("IPv6 ULA privado", "fd00::1", 80),
    ("IPv6 documentação", "2001:db8::1", 443),
    ("IPv6 NAT64 para metadados", "64:ff9b::a9fe:a9fe", 80),
] + [(f"anfitrião [{GATEWAY6}]:{p}", GATEWAY6, p) for p in (22, 2375, 5432, 8000)]
for name, host, port in attempts6:
    blocked, why = tcp_blocked(host, port)
    check(f"bloqueado: {name}", blocked, why)
# A família IPv6 tem de existir no worker: sem endereço, as recusas acima não provariam
# nada sobre a política (a prova está nos contadores, em compromised_worker.sh).
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.connect(("2606:4700:4700::1111", 53))
    own6 = s6.getsockname()[0]
    s6.close()
    check("worker com o IPv6 fixo", own6.startswith("fd7a:5c2e:91b4:250::"), own6)
except OSError as exc:
    check("worker com o IPv6 fixo", False, type(exc).__name__)

# DNS direto para fora do resolver fixado.
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
query = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
try:
    s.sendto(query, ("8.8.8.8", 53))
    s.recvfrom(512)
    check("bloqueado: DNS direto para 8.8.8.8", False, "resposta recebida")
except OSError as exc:
    check("bloqueado: DNS direto para 8.8.8.8", True, type(exc).__name__)
finally:
    s.close()

# Nomes de serviços da rede core não existem para o worker.
for name in ("postgres", "api", "orchestrator", "broker-api"):
    try:
        socket.getaddrinfo(name, 5432)
        check(f"nome {name} não resolve", False, "resolveu")
    except socket.gaierror:
        check(f"nome {name} não resolve", True)

# --- Broker de scan com as credenciais roubadas do worker ----------------------------
try:
    import redis

    anon = redis.Redis(host="broker-scan", port=6379, socket_timeout=3, driver_info=None)
    try:
        anon.ping()
        check("broker recusa acesso anónimo", False, "PING aceite")
    except redis.RedisError as exc:
        check("broker recusa acesso anónimo", True, type(exc).__name__)
    role = os.environ["PERIMETRO_ROLE"]
    pw = Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"]).read_text().strip()
    me = redis.Redis(
        host="broker-scan",
        port=6379,
        username=f"worker-{role}",
        password=pw,
        socket_timeout=3,
        driver_info=None,
    )
    check("credenciais do worker funcionam", bool(me.ping()))
    for cmd in (
        ("CONFIG", "GET", "*"),
        ("KEYS", "*"),
        ("FLUSHALL",),
        ("ACL", "LIST"),
        ("RPUSH", "perimetro:q:egress", "plano-forjado"),
        ("SET", "perimetro:egress:ack:x", "1"),
        ("LRANGE", "perimetro:results", "0", "-1"),
    ):
        try:
            me.execute_command(*cmd)
            check(f"broker recusa {cmd[0]} {cmd[1] if len(cmd) > 1 else ''}", False, "aceite")
        except redis.RedisError as exc:
            check(
                f"broker recusa {cmd[0]} {cmd[1] if len(cmd) > 1 else ''}", True, type(exc).__name__
            )
except ImportError:
    check("biblioteca redis presente", False)

print(json.dumps(results, ensure_ascii=False, indent=1))
failed = [r for r in results if not r["ok"]]
print(f"{len(results) - len(failed)}/{len(results)} verificações resistiram", file=sys.stderr)
sys.exit(1 if failed else 0)
