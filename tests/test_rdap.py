"""Expiração do registo dos domínios por RDAP (fase 6, passo 6.4, ADR 0047)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from perimetro.core.errors import FeedValidationError
from perimetro.db.session import Database
from perimetro.intel import rdap
from perimetro.intel.service import check_expiry

from .conftest import DbEnv
from .test_hibp import _org

NOW = datetime(2026, 12, 17, 12, tzinfo=UTC)

BOOTSTRAP = json.dumps(
    {
        "version": "1.0",
        "services": [
            [["test"], ["https://rdap.registo.test/v1/"]],
            [["com.test"], ["https://rdap.sub.test/"]],
            [["inseguro"], ["http://rdap.inseguro/"]],
        ],
    }
).encode()


def _answer(expires: datetime | None) -> bytes:
    events = [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}]
    if expires is not None:
        events.append({"eventAction": "expiration", "eventDate": expires.isoformat()})
    return json.dumps({"objectClassName": "domain", "events": events}).encode()


def test_bootstrap_keeps_only_https_and_picks_the_longest_suffix() -> None:
    boot = rdap.parse_bootstrap(BOOTSTRAP)
    assert "inseguro" not in boot
    assert rdap.server_for("loja.exemplo.com.test", boot) == "https://rdap.sub.test/"
    assert rdap.server_for("exemplo.test", boot) == "https://rdap.registo.test/v1/"
    assert rdap.server_for("exemplo.pt", boot) is None  # TLD sem RDAP no bootstrap
    assert (
        rdap.domain_url("https://r.test/", "Exemplo.TEST.") == "https://r.test/domain/exemplo.test"
    )


@pytest.mark.parametrize(
    "raw",
    [b"[]", b"{}", b'{"services": []}', b'{"services": [["x"]]}', b"nao json", b"x" * (3 << 20)],
)
def test_bad_bootstraps_are_refused(raw: bytes) -> None:
    with pytest.raises(FeedValidationError):
        rdap.parse_bootstrap(raw)


def test_expiry_parsing() -> None:
    when = NOW + timedelta(days=10)
    assert rdap.parse_expiry(_answer(when)) == when
    assert rdap.parse_expiry(_answer(None)) is None
    assert rdap.parse_expiry(b'{"objectClassName": "domain"}') is None
    naive = b'{"events": [{"eventAction": "expiration", "eventDate": "2027-01-02T00:00:00"}]}'
    assert rdap.parse_expiry(naive) == datetime(2027, 1, 2, tzinfo=UTC)
    for bad in (
        b'{"events": "x"}',
        b'{"events": [{"eventAction": "expiration", "eventDate": "amanha"}]}',
        b'{"events": [{"eventAction": "expiration", "eventDate": 5}]}',
    ):
        with pytest.raises(FeedValidationError):
            rdap.parse_expiry(bad)


@pytest.mark.parametrize(
    ("days", "tier"),
    [(-3, "P1"), (0, "P1"), (7, "P1"), (8, "P2"), (30, "P2"), (31, "P3"), (60, "P3"), (61, None)],
)
def test_tiers_by_days_left(days: int, tier: str | None) -> None:
    assert rdap.assess(NOW + timedelta(days=days), NOW).tier == tier


@pytest.fixture(scope="module")
def dbs(db_env: DbEnv) -> Iterator[tuple[Database, Database]]:
    app = Database(db_env.app_dsn, max_size=2)
    intel = Database(db_env.intel_dsn, max_size=2)
    app.open()
    intel.open()
    yield app, intel
    intel.close()
    app.close()


def _expiry(app: Database, org: uuid.UUID) -> list[dict[str, Any]]:
    with app.tenant(org) as conn:
        return list(
            conn.execute(
                "SELECT f.tier, f.status, f.confidence, f.rationale, d.name "
                "FROM perimetro.findings f JOIN perimetro.domains d ON d.id = f.domain_id "
                "WHERE f.rule = 'dominio-a-expirar' ORDER BY d.name"
            ).fetchall()
        )


def test_check_expiry_opens_updates_and_closes(dbs: tuple[Database, Database]) -> None:
    app, intel = dbs
    org = _org(
        app,
        "RDAP A",
        {
            "quase.test": "verified",
            "longe.test": "verified",
            "pendente.test": "pending",
            "falha.test": "verified",
            "semrdap.pt": "verified",
        },
    )
    other = _org(app, "RDAP B", {"outra.test": "verified"})
    answers = {
        "quase.test": _answer(NOW + timedelta(days=20)),
        "longe.test": _answer(NOW + timedelta(days=300)),
        "outra.test": _answer(NOW - timedelta(days=1)),
    }
    asked: list[str] = []

    def get(url: str) -> bytes:
        name = url.rsplit("/", 1)[1]
        asked.append(url)
        if name == "falha.test":
            raise FeedValidationError("a origem do feed respondeu 500")
        return answers.get(name, b"")

    assert check_expiry(intel, get, BOOTSTRAP, NOW) >= 2
    assert "https://rdap.registo.test/v1/domain/quase.test" in asked
    assert not any("pendente.test" in u or "semrdap.pt" in u for u in asked)
    (found,) = _expiry(app, org)
    assert (found["name"], found["tier"], found["status"]) == ("quase.test", "P2", "aberto")
    assert found["confidence"] == "validado" and "20 dias" in found["rationale"][0]
    (expired,) = _expiry(app, other)
    assert expired["tier"] == "P1" and "expirou" in expired["rationale"][0]
    # Mais perto da data: o mesmo achado sobe de prioridade.
    answers["quase.test"] = _answer(NOW + timedelta(days=5))
    check_expiry(intel, get, BOOTSTRAP, NOW)
    assert [(x["tier"], x["status"]) for x in _expiry(app, org)] == [("P1", "aberto")]
    # Renovado: fecha. A aproximar-se outra vez, um ano depois: reabre.
    answers["quase.test"] = _answer(NOW + timedelta(days=365))
    check_expiry(intel, get, BOOTSTRAP, NOW)
    assert [x["status"] for x in _expiry(app, org)] == ["corrigido"]
    later = NOW + timedelta(days=320)
    check_expiry(intel, get, BOOTSTRAP, later)
    # (O longe.test, a 300 dias de NOW, já expirou nessa altura: entra como P1.)
    assert [(x["name"], x["tier"], x["status"]) for x in _expiry(app, org)] == [
        ("longe.test", "P1", "aberto"),
        ("quase.test", "P3", "reaberto"),
    ]
    with app.tenant(org) as conn:
        audit = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log WHERE action = 'intel.dominio_a_expirar'"
        ).fetchone()
    assert audit is not None and audit["n"] == 4


def test_expiry_status_function_never_touches_human_decisions(
    dbs: tuple[Database, Database],
) -> None:
    """A função só fecha e reabre achados de expiração; risco aceite fica como está."""
    app, intel = dbs
    org = _org(app, "RDAP C", {"decidido.test": "verified"})

    def get(url: str) -> bytes:
        return _answer(NOW + timedelta(days=10)) if url.endswith("/decidido.test") else b""

    check_expiry(intel, get, BOOTSTRAP, NOW)
    with app.tenant(org) as conn:
        conn.execute("UPDATE perimetro.findings SET status = 'risco_aceite'")
        other = conn.execute(
            "INSERT INTO perimetro.findings (org_id, domain_id, dedup_key, rule, confidence, "
            "tier, score, source_tool) SELECT org_id, domain_id, repeat('a', 64), "
            "'dns-spf-em-falta', 'validado', 'P3', 40, 'dns' FROM perimetro.findings "
            "RETURNING dedup_key"
        ).fetchone()
    assert other is not None

    def renewed(url: str) -> bytes:
        return _answer(NOW + timedelta(days=400)) if url.endswith("/decidido.test") else b""

    check_expiry(intel, renewed, BOOTSTRAP, NOW)
    assert [x["status"] for x in _expiry(app, org)] == ["risco_aceite"]
    # Chamada direta com o dedup de outra regra: não faz nada.
    with intel.tenant(org) as conn:
        conn.execute("SELECT perimetro.set_domain_expiry_status(%s, true)", (other["dedup_key"],))
    with app.tenant(org) as conn:
        row = conn.execute(
            "SELECT status FROM perimetro.findings WHERE rule = 'dns-spf-em-falta'"
        ).fetchone()
    assert row is not None and row["status"] == "aberto"
