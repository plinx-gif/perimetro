"""Token bucket do BFF: ritmo, rajada, memória limitada e configuração."""

from __future__ import annotations

import pytest

from perimetro.bff.ratelimit import (
    DEFAULT_LIMITS,
    Limit,
    RateLimits,
    TokenBuckets,
    session_key,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_burst_then_refill_at_rate() -> None:
    clock = Clock()
    buckets = TokenBuckets(Limit(rate=2.0, burst=3), clock=clock)
    assert [buckets.hit("a").allowed for _ in range(4)] == [True, True, True, False]
    refused = buckets.hit("a")
    assert refused.retry_after == 1 and not refused.allowed
    clock.now += 0.5  # 2/s: meio segundo dá um pedido
    assert buckets.hit("a").allowed
    assert not buckets.hit("a").allowed
    clock.now += 100  # nunca acumula acima da rajada
    assert [buckets.hit("a").allowed for _ in range(4)] == [True, True, True, False]


def test_retry_after_rounds_up_for_slow_rates() -> None:
    clock = Clock()
    buckets = TokenBuckets(Limit(rate=0.1, burst=1), clock=clock)
    assert buckets.hit("a").allowed
    assert buckets.hit("a").retry_after == 10
    clock.now += 4
    assert buckets.hit("a").retry_after == 6


def test_keys_are_independent() -> None:
    buckets = TokenBuckets(Limit(rate=1.0, burst=1), clock=Clock())
    assert buckets.hit("a").allowed
    assert not buckets.hit("a").allowed
    assert buckets.hit("b").allowed


def test_refusals_are_logged_once_per_interval() -> None:
    clock = Clock()
    buckets = TokenBuckets(Limit(rate=0.001, burst=1), clock=clock)
    buckets.hit("a")
    logs = [buckets.hit("a").log for _ in range(5)]
    assert logs == [True, False, False, False, False]
    clock.now += 61
    assert buckets.hit("a").log


def test_memory_is_bounded_and_evicts_least_recent() -> None:
    buckets = TokenBuckets(Limit(rate=1.0, burst=1), max_keys=3, clock=Clock())
    for key in ("a", "b", "c"):
        buckets.hit(key)
    buckets.hit("a")  # "a" passa a ser a mais recente
    buckets.hit("d")  # sai "b"
    assert len(buckets) == 3
    assert not buckets.hit("a").allowed  # "a" ficou: continua vazio
    assert buckets.hit("b").allowed  # "b" saiu: recomeça cheio


def test_clock_going_backwards_does_not_mint_tokens() -> None:
    clock = Clock()
    buckets = TokenBuckets(Limit(rate=1.0, burst=1), clock=clock)
    assert buckets.hit("a").allowed
    clock.now -= 50
    assert not buckets.hit("a").allowed


def test_from_spec_defaults_and_custom() -> None:
    RateLimits.from_spec()
    RateLimits.from_spec(DEFAULT_LIMITS)
    limits = RateLimits.from_spec(" session=5:10 , ip=1.5:3,auth=0.2:2 ")
    assert [limits.ip.hit("x").allowed for _ in range(4)] == [True, True, True, False]


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "ip=10:60,auth=1:30",  # falta um âmbito
        "ip=10:60,auth=1:30,session=10:100,extra=1:1",
        "ip=0:60,auth=1:30,session=10:100",  # ritmo zero
        "ip=10:0,auth=1:30,session=10:100",  # rajada zero
        "ip=-1:60,auth=1:30,session=10:100",
        "ip=1e3:60,auth=1:30,session=10:100",
        "ip=10:60;auth=1:30;session=10:100",
        "ip=99999:60,auth=1:30,session=10:100",
    ],
)
def test_from_spec_rejects_invalid(spec: str) -> None:
    with pytest.raises(ValueError):
        RateLimits.from_spec(spec)


def test_session_key_is_a_hash_not_the_cookie() -> None:
    key = session_key("valor-secreto-do-cookie")
    assert len(key) == 32 and "secreto" not in key
    assert key == session_key("valor-secreto-do-cookie")
    assert key != session_key("outro")
    session_key("\udcff")  # cookies com bytes inválidos não rebentam
