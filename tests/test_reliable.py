"""Fila durável (ADR 0050): lógica com um Redis em memória. Os testes contra um
redis-server real, com a ACL de produção, estão em test_broker_acl.py."""

from __future__ import annotations

import pytest

from perimetro.core.reliable import ReliableQueue, in_flight_key
from perimetro.processor.service import serve


class Lists:
    def __init__(self) -> None:
        self.data: dict[str, list[bytes]] = {}

    def _l(self, name: str) -> list[bytes]:
        return self.data.setdefault(name, [])

    def blmove(self, src: str, dst: str, timeout: float, a: str, b: str) -> bytes | None:
        return self.lmove(src, dst, a, b)

    def lmove(self, src: str, dst: str, a: str, b: str) -> bytes | None:
        source = self._l(src)
        if not source:
            return None
        item = source.pop(0 if a == "LEFT" else -1)
        if b == "LEFT":
            self._l(dst).insert(0, item)
        else:
            self._l(dst).append(item)
        return item

    def lrange(self, name: str, start: int, end: int) -> list[bytes]:
        return list(self._l(name)[start : None if end == -1 else end + 1])

    def lrem(self, name: str, count: int, value: bytes) -> int:
        if value in self._l(name):
            self._l(name).remove(value)
            return 1
        return 0


def test_in_flight_key_is_outside_the_queues_namespace() -> None:
    assert in_flight_key("perimetro:q:ports", "worker-ports") == (
        "perimetro:em-curso:q:ports:worker-ports"
    )
    assert in_flight_key("perimetro:results", "processor") == "perimetro:em-curso:results:processor"
    for consumer in ("", "A", "x" * 40, "a:b", "a*"):
        with pytest.raises(ValueError, match="inválidos"):
            in_flight_key("perimetro:results", consumer)
    with pytest.raises(ValueError, match="inválidos"):
        in_flight_key("outra:fila", "processor")


def test_give_back_keeps_the_order() -> None:
    redis = Lists()
    redis.data["perimetro:results"] = [b"1", b"2", b"3", b"4"]
    q = ReliableQueue(redis, "perimetro:results", "p")
    assert q.take(1) == b"1"
    assert q.take(1) == b"2"
    assert q.pending() == [b"1", b"2"]
    assert q.give_back() == 2
    assert redis.data["perimetro:results"] == [b"1", b"2", b"3", b"4"]


def test_processor_resumes_then_waits_while_the_database_is_down() -> None:
    redis = Lists()
    redis.data["perimetro:results"] = [b"novo-1", b"novo-2"]
    redis.data["perimetro:em-curso:results:p"] = [b"interrompido"]
    q = ReliableQueue(redis, "perimetro:results", "p")
    seen: list[bytes] = []
    down = {"novo-1": 1}  # a BD falha uma vez neste resultado

    def handle(raw: bytes) -> str:
        seen.append(raw)
        if down.get(raw.decode(), 0) > 0:
            down[raw.decode()] -= 1
            return "adiado"
        return "ok"

    waits: list[float] = []
    serve(q, handle, sleep=waits.append, iterations=4)
    assert seen == [b"interrompido", b"novo-1", b"novo-1", b"novo-2"]
    assert waits == [30]
    assert q.pending() == []
    assert redis.data["perimetro:results"] == []


def test_processor_gives_back_the_resumed_message_if_the_database_is_down() -> None:
    redis = Lists()
    redis.data["perimetro:em-curso:results:p"] = [b"interrompido"]
    q = ReliableQueue(redis, "perimetro:results", "p")
    waits: list[float] = []
    serve(q, lambda _raw: "adiado", sleep=waits.append, iterations=0)
    assert redis.data["perimetro:results"] == [b"interrompido"]
    assert q.pending() == []
    assert waits == [30]
