"""Resumo semanal com as três ações da semana (fase 6, passo 6.3, ADR 0046)."""

from __future__ import annotations

import json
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


def _weekly(db: Database, scan: Scan) -> list[dict[str, Any]]:
    with db.tenant(scan.org) as conn:
        return list(
            conn.execute(
                "SELECT id, channel_id, week FROM perimetro.alert_deliveries "
                "WHERE week IS NOT NULL ORDER BY created_at"
            ).fetchall()
        )


def _next_week() -> date:
    return svc.week_start(datetime.now(UTC).date()) + timedelta(days=7)


def test_week_arithmetic() -> None:
    assert svc.week_start(date(2026, 12, 17)) == date(2026, 12, 14)  # quinta → segunda
    assert svc.week_start(date(2026, 12, 14)) == date(2026, 12, 14)
    assert svc.week_start(date(2027, 1, 3)) == date(2026, 12, 28)  # domingo


def test_queue_once_per_channel_and_week(db: Database) -> None:
    scan, ids = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/semana|P1")
    _channel(db, scan, "email", "desligado@exemplo.pt", enabled=False)
    # Canal criado esta semana: só recebe a partir da segunda-feira seguinte.
    svc.enqueue_weekly(db, datetime.now(UTC).date())
    assert _weekly(db, scan) == []
    monday = _next_week()
    assert svc.enqueue_weekly(db, monday + timedelta(days=2)) >= 1
    (d,) = _weekly(db, scan)
    assert d["channel_id"] == ids["w"] and d["week"] == monday
    svc.enqueue_weekly(db, monday + timedelta(days=5))  # idempotente
    assert len(_weekly(db, scan)) == 1
    # O resumo mensal e o semanal convivem no mesmo canal.
    svc.enqueue_monthly(db, svc.month_start(monday) + timedelta(days=40))
    with db.tenant(scan.org) as conn:
        n = conn.execute(
            "SELECT count(*) AS n FROM perimetro.alert_deliveries WHERE channel_id = %s "
            "AND (week IS NOT NULL OR period IS NOT NULL)",
            (ids["w"],),
        ).fetchone()
    assert n is not None and n["n"] == 2


def test_weekly_names_three_actions_with_the_fix(db: Database) -> None:
    scan, ids = _finished_scan(
        db, w="webhook|https://hooks.exemplo.pt/acoes|P1", e="email|dono@exemplo.pt|P1"
    )
    with db.tenant(scan.org) as conn:
        domain = conn.execute("SELECT id, name FROM perimetro.domains").fetchone()
        assert domain is not None
        # Além do P1 e do P2 do scan: dois achados de DNS do domínio e um HSTS repetido em
        # dois nomes, que conta como uma ação só. O P1 antigo fica fora do prazo e vem
        # primeiro; entre os P3 ganha a pontuação mais alta.
        for rule, tier, score, host in (
            ("dns-dmarc-em-falta", "P3", 40, None),
            ("dns-caa-em-falta", "P4", 20, None),
            ("http-hsts-em-falta", "P3", 60, "a." + domain["name"]),
            ("http-hsts-em-falta", "P3", 50, "b." + domain["name"]),
        ):
            conn.execute(
                "INSERT INTO perimetro.findings (org_id, domain_id, hostname, dedup_key, rule, "
                "confidence, tier, score, source_tool) "
                "VALUES (perimetro.current_org(), %s, %s, "
                "encode(sha256(gen_random_uuid()::text::bytea), 'hex'), %s, "
                "'validado', %s, %s, 'dns')",
                (domain["id"], host, rule, tier, score),
            )
        conn.execute(
            "UPDATE perimetro.findings SET first_seen = now() - interval '10 days' "
            "WHERE tier = 'P1'"
        )
    svc.enqueue_weekly(db, _next_week())
    by_channel = {d["channel_id"]: d for d in _weekly(db, scan)}
    sent = Sent()
    assert svc.process_one(db, _cfg(sent), by_channel[ids["w"]]["id"], scan.org) == "enviado"
    payload = json.loads(sent.webhooks[0][2])
    assert payload["tipo"] == "perimetro.resumo.semanal"
    assert payload["semana"].startswith(str(_next_week().isocalendar().year) + "-W")
    actions = payload["acoes"]
    assert len(actions) == 3
    assert actions[0]["prioridade"] == "P1" and actions[0]["fora_do_prazo"] is True
    hsts = next(a for a in actions if a["regra"] == "http-hsts-em-falta")
    assert hsts["ativos"] == ["a." + domain["name"], "b." + domain["name"]]
    assert hsts["titulo"] == f"Ativar HSTS em a.{domain['name']}"
    assert {a["regra"] for a in actions}.isdisjoint({"dns-caa-em-falta", "dns-dmarc-em-falta"})
    assert svc.process_one(db, _cfg(sent), by_channel[ids["e"]]["id"], scan.org) == "enviado"
    ((to, subject, text),) = sent.emails
    assert to == "dono@exemplo.pt"
    assert subject.startswith(f"Perímetro: 3 ações para a semana {payload['semana']} (")
    assert "Se esta semana só fizer três coisas:" in text
    assert f"1. [P1] {actions[0]['titulo']} (fora do prazo)" in text
    assert f"em a.{domain['name']}, b.{domain['name']}" in text
    with db.tenant(scan.org) as conn:
        audit = conn.execute(
            "SELECT details FROM perimetro.audit_log WHERE action = 'alerta.enviado' "
            "AND target = %s",
            (str(ids["e"]),),
        ).fetchone()
    assert audit is not None and audit["details"]["semana"] == str(_next_week())


def test_weekly_without_open_findings() -> None:
    subject, text = svc.email_text(
        {
            "tipo": "perimetro.resumo.semanal",
            "semana": "2026-W51",
            "organizacao": "Exemplo",
            "acoes": [],
            "abertos": {"P1": 0, "P2": 0, "P3": 0, "P4": 0},
            "prazo_ultrapassado": 0,
            "novos_na_semana": 0,
            "corrigidos_na_semana": 3,
            "painel": "https://perimetro.exemplo.pt/",
        }
    )
    assert subject == "Perímetro: 0 ações para a semana 2026-W51 (0 em aberto, 0 fora do prazo)"
    assert "Nada em aberto." in text and "3 corrigidos" in text
