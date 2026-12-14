"""Execução de um Command com isolamento de processo e limites rígidos.

* Nunca ``shell=True``: argv em lista, executável resolvido só a partir de um diretório
  fixo de binários (sem depender do PATH).
* Ambiente mínimo: nenhuma variável do processo pai (segredos, proxies) é herdada.
* Grupo de processos próprio: no timeout ou se a saída exceder o limite, SIGKILL ao grupo
  inteiro, o que cobre processos filhos e alvos "tarpit".
* stdout limitado em bytes; stderr descartado para evitar inundar os logs.
"""

from __future__ import annotations

import contextlib
import os
import selectors
import signal

# B404: uso controlado, sem shell e com argv fixo
import subprocess  # nosec B404
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from perimetro.core.errors import ScanOutputError
from perimetro.core.manifest import Tool
from perimetro.scanners.commands import Command

DEFAULT_BIN_DIR = Path("/opt/perimetro/bin")
_CHUNK = 64 * 1024
_ALLOWED_TOOLS = frozenset(t.value for t in Tool)


@dataclass(frozen=True, slots=True)
class RunResult:
    returncode: int
    stdout: bytes
    duration_seconds: float


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()


def run(command: Command, bin_dir: Path = DEFAULT_BIN_DIR) -> RunResult:
    name = command.argv[0] if command.argv else ""
    if name not in _ALLOWED_TOOLS or name != command.tool.value:
        raise ScanOutputError(f"executável não permitido: {name[:32]!r}")
    executable = bin_dir / name
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ScanOutputError(f"ferramenta não instalada: {command.argv[0]}")
    # Diretório de trabalho privado (0700) por execução, apagado no fim: nada de /tmp
    # partilhado entre ferramentas ou tarefas.
    with tempfile.TemporaryDirectory(prefix="perimetro-") as workdir:
        env = {"PATH": str(bin_dir), "HOME": workdir, "TMPDIR": workdir, "LANG": "C.UTF-8"}
        return _execute(command, executable, env, workdir)


def _execute(command: Command, executable: Path, env: dict[str, str], workdir: str) -> RunResult:
    start = time.monotonic()
    deadline = start + command.timeout_seconds
    # B603: argv construído em commands.py
    proc = subprocess.Popen(  # noqa: S603  # nosec B603
        [str(executable), *command.argv[1:]],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd=workdir,
        start_new_session=True,
        close_fds=True,
    )
    if proc.stdout is None:  # impossível com stdout=PIPE; verificado sem assert (-O)
        _kill_group(proc)
        raise ScanOutputError("stdout indisponível")
    output = bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_group(proc)
                raise ScanOutputError(f"{command.tool}: timeout de {command.timeout_seconds}s")
            if not sel.select(timeout=min(remaining, 1.0)):
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(proc.stdout.fileno(), _CHUNK)
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > command.max_output_bytes:
                _kill_group(proc)
                raise ScanOutputError(f"{command.tool}: saída acima do limite")
    try:
        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as exc:
        _kill_group(proc)
        raise ScanOutputError(f"{command.tool}: timeout ao terminar") from exc
    finally:
        # Garante que não ficam filhos órfãos do grupo.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    return RunResult(returncode, bytes(output), time.monotonic() - start)
