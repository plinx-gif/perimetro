"""Protocolo de mensagens do broker de scan (Redis com ACL por papel).

Filas (listas Redis), cada uma acessível só aos papéis que precisam dela:

* ``perimetro:q:egress``   orquestrador escreve, controlador de egress lê;
* ``perimetro:q:<papel>``  orquestrador escreve, worker desse papel lê;
* ``perimetro:results``    workers escrevem, orquestrador lê;
* ``perimetro:egress:ack:<nonce>``  controlador escreve, orquestrador lê.

As mensagens são JSON pequeno com tamanho máximo; o conteúdo útil (o plano) é assinado
e verificado por quem o consome, por isso uma mensagem forjada no broker não dá
autorização a ninguém.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from perimetro.core.manifest import MAX_TOKEN_BYTES, Tool

EGRESS_QUEUE = "perimetro:q:egress"
RESULTS_QUEUE = "perimetro:results"
ACK_PREFIX = "perimetro:egress:ack:"
MAX_MESSAGE_BYTES = MAX_TOKEN_BYTES + 4096
MAX_RESULT_BYTES = 8 * 1024 * 1024


def role_queue(role: str) -> str:
    return f"perimetro:q:{role}"


class _Msg(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class StepMessage(_Msg):
    token: str = Field(max_length=MAX_TOKEN_BYTES)
    tool: Tool


class EgressMessage(_Msg):
    token: str = Field(max_length=MAX_TOKEN_BYTES)
    # grant: abrir o egress para o plano; revoke: kill switch (retirar IP e revogar).
    action: Literal["grant", "revoke"] = "grant"


class OutcomeMessage(_Msg):
    hostname: str = Field(max_length=253)
    ip: str = Field(max_length=45)
    ran: bool
    reason: str = Field(max_length=200)
    returncode: int | None = None
    stdout_b64: str | None = None


class ResultMessage(_Msg):
    job_id: str = Field(max_length=36)
    org_id: str = Field(max_length=36)
    tool: Tool
    outcomes: tuple[OutcomeMessage, ...] = Field(max_length=4096)


def encode(message: BaseModel) -> bytes:
    data = message.model_dump_json().encode()
    if len(data) > MAX_RESULT_BYTES:
        raise ValueError("mensagem demasiado grande")
    return data


def decode[T: BaseModel](raw: bytes | str, model: type[T], limit: int = MAX_MESSAGE_BYTES) -> T:
    data = raw.encode() if isinstance(raw, str) else raw
    if len(data) > limit:
        raise ValueError("mensagem demasiado grande")
    try:
        parsed: Any = json.loads(data)
    except RecursionError:
        # JSON aninhado em profundidade ("[[[[..."): sem isto, a exceção não era
        # ValueError e derrubava o ciclo do serviço (mensagem venenosa).
        raise ValueError("mensagem aninhada demais") from None
    return model.model_validate(parsed)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
