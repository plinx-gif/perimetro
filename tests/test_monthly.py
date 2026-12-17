"""Resumo mensal pelos canais de alerta (fase 5, passo 5.2, ADR 0039)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest

from perimetro.db.session import Database
from perimetro.notifier import service as svc

from .conftest import DbEnv
from .test_alert_service import Sent, _cfg, _channel, _finished_scan
from .test_processor import Scan


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _next_month(day: date) -> date:
    return svc.month_start(svc.month_start(day) + timedelta(days=32))


def _monthly(db: Database, scan: Scan) -> list[dict[str, Any]]:
    with db.tenant(scan.org) as conn:
        return list(
            conn.execute(
                "SELECT id, channel_id, period, status FROM perimetro.alert_deliveries "
                "WHERE period IS NOT NULL ORDER BY created_at"
            ).fetchall()
        )


def test_month_arithmetic() -> None:
    assert svc.previous_month(date(2026, 1, 15)) == date(2025, 12, 1)
    assert svc.previous_month(date(2026, 3, 1)) == date(2026, 2, 1)
    assert svc.month_start(date(2026, 12, 31)) == date(2026, 12, 1)


def test_queue_once_per_channel_and_month(db: Database) -> None:
    scan, ids = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/mensal|P1")
    off = _channel(db, scan, "email", "desligado@exemplo.pt", enabled=False)
    this_month = svc.month_start(datetime.now(UTC).date())
    # No mês seguinte, o resumo é deste mês, para os canais ativos que já existiam.
    later = _next_month(this_month) + timedelta(days=2)
    assert svc.enqueue_monthly(db, later) >= 1
    (d,) = _monthly(db, scan)
    assert d["channel_id"] == ids["w"] and d["period"] == this_month
    assert off != d["channel_id"]
    # Idempotente: correr outra vez (outra hora, outro serviço) não duplica.
    svc.enqueue_monthly(db, later)
    assert len(_monthly(db, scan)) == 1
    # Um canal criado este mês não recebe o resumo do mês passado.
    svc.enqueue_monthly(db, this_month + timedelta(days=3))
    assert [x["period"] for x in _monthly(db, scan)] == [this_month]


def test_monthly_webhook_and_email_content(db: Database) -> None:
    scan, ids = _finished_scan(
        db, w="webhook|https://hooks.exemplo.pt/resumo|P1", e="email|dono@exemplo.pt|P1"
    )
    with db.tenant(scan.org) as conn:
        # Os achados abriram há 10 dias: o P1 (prazo de 3 dias) está fora do prazo.
        conn.execute("UPDATE perimetro.findings SET first_seen = now() - interval '10 days'")
    this_month = svc.month_start(datetime.now(UTC).date())
    svc.enqueue_monthly(db, _next_month(this_month))
    sent = Sent()
    by_channel = {d["channel_id"]: d for d in _monthly(db, scan)}
    assert svc.process_one(db, _cfg(sent), by_channel[ids["w"]]["id"], scan.org) == "enviado"
    ((_, _, body, _),) = sent.webhooks
    payload = json.loads(body)
    assert payload["tipo"] == "perimetro.resumo.mensal"
    assert payload["mes"] == this_month.strftime("%Y-%m")
    assert payload["novos_no_mes"] == 2 and payload["corrigidos_no_mes"] == 0
    assert payload["dias_medianos_ate_corrigir"] is None
    assert sum(payload["abertos"].values()) == 2
    assert payload["prazo_ultrapassado"] >= 1
    late = payload["atrasados"][0]
    assert late["prioridade"] == "P1" and late["dias_de_atraso"] >= 6
    assert svc.process_one(db, _cfg(sent), by_channel[ids["e"]]["id"], scan.org) == "enviado"
    ((to, subject, text),) = sent.emails
    assert to == "dono@exemplo.pt"
    assert subject.startswith(f"Perímetro: resumo de {payload['mes']} (2 em aberto, ")
    assert "Fora do prazo" in text and "dias de atraso" in text
    with db.tenant(scan.org) as conn:
        audit = conn.execute(
            "SELECT details FROM perimetro.audit_log WHERE action = 'alerta.enviado' "
            "AND target = %s",
            (str(ids["e"]),),
        ).fetchone()
    assert audit is not None and audit["details"]["mes"] == str(this_month)


def test_summary_stays_inside_the_organization(db: Database) -> None:
    a, ids_a = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/a|P1")
    b, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/b|P1")
    this_month = svc.month_start(datetime.now(UTC).date())
    svc.enqueue_monthly(db, _next_month(this_month))
    (d,) = _monthly(db, a)
    # A entrega de A não é visível nem processável na organização B.
    assert svc.process_one(db, _cfg(Sent()), d["id"], b.org) is None
    sent = Sent()
    assert svc.process_one(db, _cfg(sent), d["id"], a.org) == "enviado"
    payload = json.loads(sent.webhooks[0][2])
    assert sum(payload["abertos"].values()) == 2  # só os achados de A
    assert ids_a["w"] == d["channel_id"] and uuid.UUID(str(b.org)) != a.org
