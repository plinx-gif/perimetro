"""Fila durável sobre listas Redis (ADR 0050).

Antes, os consumidores retiravam a mensagem com BLPOP: se o processo morresse a meio
(OOM, reinício do contentor, atualização), a mensagem perdia-se e o scan ficava parado
até o orquestrador o dar como falhado (3 h). Agora a mensagem passa atomicamente da
fila para uma lista "em curso" do consumidor (BLMOVE) e só sai de lá quando foi
tratada. Ao arrancar, o consumidor encontra o que ficou a meio.

Entrega "pelo menos uma vez": quem consome tem de tolerar repetições. O processador já
o faz (``scan_steps`` UNIQUE); o worker retoma o passo que tinha reclamado (o nonce do
passo guarda o dono, ver ``RedisNonceStore``).

Cada consumidor tem um nome fixo (o papel): com uma réplica por papel, a lista em curso
de quem morreu é a mesma que o substituto lê. Com várias réplicas, cada uma precisa do
seu nome (``PERIMETRO_CONSUMER``), senão uma retomaria o trabalho da outra.
"""

from __future__ import annotations

import re
from typing import Any

IN_FLIGHT_PREFIX = "perimetro:em-curso:"
MAX_RECOVER = 1_000  # teto de segurança ao retomar (nunca devia passar de 1)
_CONSUMER_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def in_flight_key(queue: str, consumer: str) -> str:
    """``perimetro:q:ports`` → ``perimetro:em-curso:q:ports:<consumidor>``. Fora de
    ``perimetro:q:*`` de propósito: o orquestrador escreve nas filas, mas a ACL não o
    deixa pôr nada na lista em curso de um worker (o que lá está é retomado)."""
    if not _CONSUMER_RE.fullmatch(consumer) or not queue.startswith("perimetro:"):
        raise ValueError("fila ou consumidor inválidos")
    return f"{IN_FLIGHT_PREFIX}{queue.removeprefix('perimetro:')}:{consumer}"


class ReliableQueue:
    """Uma fila e a lista em curso de um consumidor."""

    def __init__(self, client: Any, queue: str, consumer: str) -> None:
        self._client = client
        self.queue = queue
        self.in_flight = in_flight_key(queue, consumer)

    def pending(self) -> list[bytes]:
        """O que ficou a meio na última execução deste consumidor (mais antigo primeiro)."""
        return [bytes(x) for x in self._client.lrange(self.in_flight, 0, MAX_RECOVER - 1)]

    def take(self, timeout: float) -> bytes | None:
        """Espera por uma mensagem e passa-a para a lista em curso, de forma atómica."""
        item = self._client.blmove(self.queue, self.in_flight, timeout, "LEFT", "RIGHT")
        return None if item is None else bytes(item)

    def done(self, raw: bytes) -> None:
        """Tratada (com sucesso ou recusada): sai da lista em curso."""
        self._client.lrem(self.in_flight, 1, raw)

    def give_back(self) -> int:
        """Devolve à cabeça da fila tudo o que está em curso, pela ordem original. Para
        quando não se consegue tratar agora (BD em baixo) e outro pode tentar."""
        moved = 0
        while moved < MAX_RECOVER and (
            self._client.lmove(self.in_flight, self.queue, "RIGHT", "LEFT") is not None
        ):
            moved += 1
        return moved
