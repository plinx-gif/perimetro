"""Alertas com a BD real: caixa de saída, envio, novas tentativas e isolamento."""

from __future__ import annotations

import hashlib
import hmac
import json
import ssl
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from perimetro.core import manifest as m
from perimetro.core.sealed import seal
from perimetro.db.session import Database
from perimetro.notifier import service as svc
from perimetro.notifier.guard import Destination
from perimetro.notifier.send import SendError, SmtpConfig, signature
from perimetro.processor.process import _QUEUE_ALERTS

from .conftest import DbEnv
from .test_processor import NUCLEI, Scan, _msg, _run, _scan

ALERT_KEY = X25519PrivateKey.generate()
PUBLIC_IP = "81.92.200.10"


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


@dataclass
class Sent:
    webhooks: list[tuple[Destination, str, bytes, bytes]] = field(default_factory=list)
    emails: list[tuple[str, str, str]] = field(default_factory=list)
    fail_with: Exception | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def webhook(self, dest: Destination, ip: str, body: bytes, secret: bytes, **_: Any) -> int:
        with self.lock:
            self.webhooks.append((dest, ip, body, secret))
        if self.fail_with is not None:
            raise self.fail_with
        return 204

    def email(self, _cfg: SmtpConfig, to: str, subject: str, text: str, **_: Any) -> None:
        self.emails.append((to, subject, text))
        if self.fail_with is not None:
            raise self.fail_with


def _cfg(sent: Sent, answer: str = PUBLIC_IP, opener: X25519PrivateKey = ALERT_KEY) -> svc.Config:
    return svc.Config(
        unsealer=opener,
        public_origin="https://perimetro.exemplo.pt",
        tls=ssl.create_default_context(),
        smtp=SmtpConfig("smtp.exemplo.pt", 587, "perimetro@exemplo.pt"),
        resolve=lambda _n: [answer],
        webhook=sent.webhook,
        email=sent.email,
    )


def _channel(
    db: Database,
    scan: Scan,
    kind: str,
    target: str,
    min_tier: str = "P2",
    *,
    secret: bytes = b"segredo-do-canal",
    enabled: bool = True,
) -> uuid.UUID:
    cid = uuid.uuid4()
    sealed = seal(ALERT_KEY.public_key(), cid.bytes, secret) if kind == "webhook" else None
    with db.tenant(scan.org) as conn:
        user = conn.execute(
            "SELECT requested_by FROM perimetro.scan_jobs WHERE id = %s", (scan.job,)
        ).fetchone()
        assert user is not None
        conn.execute(
            "INSERT INTO perimetro.alert_channels (id, org_id, kind, target, secret_sealed, "
            "min_tier, enabled, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (cid, scan.org, kind, target, sealed, min_tier, enabled, user["requested_by"]),
        )
    return cid


def _deliveries(db: Database, scan: Scan) -> list[dict[str, Any]]:
    with db.tenant(scan.org) as conn:
        return list(
            conn.execute(
                "SELECT id, channel_id, status, attempts, last_error, next_attempt, sent_at "
                "FROM perimetro.alert_deliveries ORDER BY created_at"
            ).fetchall()
        )


def _make_due(db: Database, scan: Scan) -> None:
    with db.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.alert_deliveries SET next_attempt = now()")


def _finished_scan(db: Database, **channels: str) -> tuple[Scan, dict[str, uuid.UUID]]:
    """Scan com achados novos (P1/P2 e abaixo) e canais criados antes de terminar."""
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    ids = {}
    for name, spec in channels.items():
        kind, target, tier = spec.split("|")
        ids[name] = _channel(db, scan, kind, target, tier)
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "ok"
    return scan, ids


def test_deliveries_follow_each_channel_threshold(db: Database) -> None:
    scan, ids = _finished_scan(db, p1="webhook|https://hooks.exemplo.pt/a|P1")
    assert {d["channel_id"] for d in _deliveries(db, scan)} == {ids["p1"]}
    # Mesmos achados, agora em P3: só os canais com limiar P3 ou P4 recebem.
    late = {
        t: _channel(db, scan, "email", f"{t.lower()}@exemplo.pt", t) for t in ("P2", "P3", "P4")
    }
    with db.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.findings SET tier = 'P3'")
        conn.execute(_QUEUE_ALERTS, {"job": scan.job})
        conn.execute(_QUEUE_ALERTS, {"job": scan.job})  # repetido não duplica
    queued = [d["channel_id"] for d in _deliveries(db, scan)]
    assert sorted(queued) == sorted([ids["p1"], late["P3"], late["P4"]])


def test_disabled_channel_gets_nothing_even_with_new_findings(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    _channel(db, scan, "email", "a@exemplo.pt", "P4", enabled=False)
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _deliveries(db, scan) == []


def test_no_alert_without_new_findings_nor_for_disabled_channels(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    _channel(db, scan, "email", "a@exemplo.pt", "P4", enabled=False)
    assert _run(db, _msg(scan, m.Tool.NUCLEI, b"")) == "ok"
    _channel(db, scan, "email", "b@exemplo.pt", "P4")
    assert _deliveries(db, scan) == []


def test_webhook_is_signed_with_the_sealed_secret_and_carries_the_changes(db: Database) -> None:
    scan, ids = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/recetor|P4")
    sent = Sent()
    assert svc.run_once(db, _cfg(sent)) >= 1
    ((dest, ip, body, secret),) = [w for w in sent.webhooks if str(scan.job).encode() in w[2]]
    assert dest == Destination("hooks.exemplo.pt", "/recetor") and ip == PUBLIC_IP
    assert secret == b"segredo-do-canal"
    payload = json.loads(body)
    assert payload["tipo"] == "perimetro.scan.alteracoes" and payload["dominio"] == "exemplo.pt"
    assert payload["novos"] == 2 and payload["corrigidos"] == 0
    assert {a["regra"] for a in payload["achados"]} >= {"git-config", "CVE-2021-41773"}
    assert payload["painel"] == "https://perimetro.exemplo.pt/"
    expected = hmac.new(secret, b"1." + body, hashlib.sha256).hexdigest()
    assert signature(secret, 1, body) == f"t=1,v1={expected}"
    (d,) = _deliveries(db, scan)
    assert d["channel_id"] == ids["w"] and d["status"] == "enviado" and d["sent_at"]
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) is None  # não reenvia


def test_email_alert(db: Database) -> None:
    scan, _ = _finished_scan(db, e="email|seguranca@exemplo.pt|P4")
    sent = Sent()
    (d,) = _deliveries(db, scan)
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) == "enviado"
    ((to, subject, text),) = sent.emails
    assert to == "seguranca@exemplo.pt"
    assert subject == "Perímetro: 2 novos e 0 reabertos em exemplo.pt"
    assert "git-config" in text and "https://perimetro.exemplo.pt/" in text


def test_failures_back_off_and_stop_at_the_fifth_attempt(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    sent = Sent(fail_with=SendError("HTTP 500"))
    (d,) = _deliveries(db, scan)
    waits = []
    for expected in ("pendente", "pendente", "pendente", "pendente", "falhou"):
        assert svc.process_one(db, _cfg(sent), d["id"], scan.org) == expected
        (row,) = _deliveries(db, scan)
        waits.append(row["next_attempt"])
        assert row["last_error"] == "HTTP 500"
        # Antes da hora marcada não se tenta outra vez.
        assert svc.process_one(db, _cfg(sent), d["id"], scan.org) is None
        _make_due(db, scan)
    assert len(sent.webhooks) == 5 and row["attempts"] == 5
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) is None  # final


def test_backoff_schedule() -> None:
    assert [int(b.total_seconds()) for b in svc.BACKOFF] == [60, 300, 1800, 7200]
    assert svc.MAX_ATTEMPTS == 5


def test_private_resolution_is_never_contacted(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    sent = Sent()
    (d,) = _deliveries(db, scan)
    assert svc.process_one(db, _cfg(sent, answer="169.254.169.254"), d["id"], scan.org) == (
        "pendente"
    )
    assert sent.webhooks == []
    (row,) = _deliveries(db, scan)
    assert "público" in row["last_error"] or "permitido" in row["last_error"]


def test_unsafe_url_stored_by_hand_is_refused_at_send_time(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|http://169.254.169.254/latest|P4")
    sent = Sent()
    (d,) = _deliveries(db, scan)
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) == "pendente"
    assert sent.webhooks == []


def test_unreadable_secret_fails_without_retries(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    sent = Sent()
    (d,) = _deliveries(db, scan)
    other = X25519PrivateKey.generate()
    assert svc.process_one(db, _cfg(sent, opener=other), d["id"], scan.org) == "falhou"
    assert sent.webhooks == []


def test_channel_disabled_after_queueing_is_not_sent(db: Database) -> None:
    scan, ids = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    with db.tenant(scan.org) as conn:
        conn.execute(
            "UPDATE perimetro.alert_channels SET enabled = false WHERE id = %s", (ids["w"],)
        )
    sent = Sent()
    (d,) = _deliveries(db, scan)
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) == "falhou"
    assert sent.webhooks == []


def test_unexpected_errors_are_retried_not_fatal(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    sent = Sent(fail_with=RuntimeError("bug"))
    (d,) = _deliveries(db, scan)
    assert svc.process_one(db, _cfg(sent), d["id"], scan.org) == "pendente"
    (row,) = _deliveries(db, scan)
    assert row["last_error"] == "erro interno"


def test_two_notifiers_never_send_the_same_alert(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    (d,) = _deliveries(db, scan)
    sent = Sent()
    gate = threading.Barrier(4)
    results: list[str | None] = []

    def worker() -> None:
        gate.wait()
        results.append(svc.process_one(db, _cfg(sent), d["id"], scan.org))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results, key=str) == sorted(["enviado", None, None, None], key=str)
    assert len(sent.webhooks) == 1


def test_wrong_org_sees_nothing_and_payload_stays_in_tenant(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    other = _scan(db, tools=(m.Tool.NUCLEI,))
    (d,) = _deliveries(db, scan)
    sent = Sent()
    # Entrega de uma organização processada no contexto de outra: não existe.
    assert svc.process_one(db, _cfg(sent), d["id"], other.org) is None
    with db.tenant(other.org) as conn:
        with pytest.raises(SendError):
            svc.build_payload(conn, scan.job, "https://p.exemplo.pt")
        assert conn.execute("SELECT count(*) AS n FROM perimetro.alert_channels").fetchone() == {
            "n": 0
        }
    assert sent.webhooks == []


def test_audit_records_each_attempt(db: Database) -> None:
    scan, _ = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    (d,) = _deliveries(db, scan)
    svc.process_one(db, _cfg(Sent()), d["id"], scan.org)
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT action, details FROM perimetro.audit_log WHERE action LIKE 'alerta.%'"
        ).fetchall()
    assert [r["action"] for r in rows] == ["alerta.enviado"]
    assert rows[0]["details"]["tentativa"] == 1


def test_only_fixes_do_not_alert_but_reopening_does(db: Database) -> None:
    from .test_scan_changes import NUC, _next

    scan, ids = _finished_scan(db, w="webhook|https://hooks.exemplo.pt/x|P4")
    second = _next(db, scan, NUC)
    assert _run(db, _msg(second, m.Tool.NUCLEI, b"")) == "ok"  # tudo corrigido
    third = _next(db, scan, NUC)
    assert _run(db, _msg(third, m.Tool.NUCLEI, NUCLEI)) == "ok"  # tudo reaberto
    with db.tenant(scan.org) as conn:
        jobs = [
            r["job_id"]
            for r in conn.execute(
                "SELECT job_id FROM perimetro.alert_deliveries WHERE channel_id = %s "
                "ORDER BY created_at",
                (ids["w"],),
            ).fetchall()
        ]
    assert jobs == [scan.job, third.job]
