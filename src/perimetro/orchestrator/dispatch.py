"""Envio de um plano para a zona de scan.

Ordem: primeiro o controlador de egress abre o nftables para os IP do plano e confirma;
só depois os passos seguem para os workers. Sem confirmação, nada é enviado (falha
fechada: um worker sem egress não chega a nenhum alvo, mas também não deve começar).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Sequence
from typing import Protocol

from perimetro.core.manifest import Tool
from perimetro.core.queue import (
    ACK_PREFIX,
    EGRESS_QUEUE,
    EgressMessage,
    StepMessage,
    encode,
    role_queue,
)
from perimetro.orchestrator.planner import PlannedJob
from perimetro.worker.execute import ROLE_TOOLS

# Ordem dos passos: portas e serviços, depois web, depois vulnerabilidades.
STEP_ORDER: tuple[Tool, ...] = (Tool.NMAP, Tool.HTTPX, Tool.NUCLEI, Tool.JSSCAN)


class Broker(Protocol):
    def rpush(self, name: str, *values: bytes) -> object: ...

    def exists(self, *names: str) -> int: ...


class DispatchError(Exception):
    pass


def _role_for(tool: Tool) -> str:
    for role, tools in ROLE_TOOLS.items():
        if tool in tools:
            return role.value
    raise DispatchError(f"nenhum papel executa {tool}")


def dispatch(  # noqa: PLR0913 - argumentos de teste só por nome
    broker: Broker,
    planned: PlannedJob,
    job_id: uuid.UUID,
    *,
    ack_timeout: float = 30.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Sequence[Tool]:
    broker.rpush(EGRESS_QUEUE, encode(EgressMessage(token=planned.token)))
    deadline = clock() + ack_timeout
    while not broker.exists(f"{ACK_PREFIX}{job_id}"):
        if clock() >= deadline:
            raise DispatchError("o controlador de egress não confirmou o plano")
        sleep(0.2)
    tools = {tool for target in planned.targets for tool in target.tools}
    sent: list[Tool] = []
    for tool in STEP_ORDER:
        if tool in tools:
            broker.rpush(
                role_queue(_role_for(tool)), encode(StepMessage(token=planned.token, tool=tool))
            )
            sent.append(tool)
    return sent
