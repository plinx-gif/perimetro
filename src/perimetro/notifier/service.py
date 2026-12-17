"""Serviço de alertas: lê a caixa de saída e envia, com novas tentativas espaçadas.

Corre num contentor próprio, com a BD (papel da aplicação, sob RLS), a chave privada que
abre os segredos dos webhooks e uma rede de saída só sua. Não tem a KEK, nem acesso ao
broker, nem aos workers.

Cada entrega é tratada numa transação da organização, com a linha bloqueada
(FOR UPDATE SKIP LOCKED): dois serviços nunca enviam o mesmo alerta. Falhas voltam a ser
tentadas ao fim de 1, 5, 30 e 120 minutos; à 5.ª falha a entrega fica "falhou".
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import ssl
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from perimetro.core.config import db_dsn
from perimetro.core.crypto import CryptoError
from perimetro.core.logs import setup_logging
from perimetro.core.sealed import open_sealed
from perimetro.db.session import Conn, Database
from perimetro.notifier.guard import (
    IPNetwork,
    Resolve,
    UnsafeDestinationError,
    resolve_pinned,
    system_resolve,
    validate_webhook_url,
)
from perimetro.notifier.send import SendError, SmtpConfig, send_email, send_webhook

log = logging.getLogger("perimetro.notifier")

BACKOFF = (timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=30), timedelta(hours=2))
MAX_ATTEMPTS = len(BACKOFF) + 1
MAX_ITEMS = 50


@dataclass(frozen=True, slots=True)
class Config:
    unsealer: X25519PrivateKey  # abre os segredos selados dos webhooks
    public_origin: str
    tls: ssl.SSLContext
    smtp: SmtpConfig | None = None
    resolve: Resolve = system_resolve
    lab_networks: tuple[IPNetwork, ...] = ()
    webhook: Callable[..., int] = send_webhook
    email: Callable[..., None] = send_email


def build_payload(conn: Conn, job: uuid.UUID, public_origin: str) -> dict[str, Any]:
    head = conn.execute(
        "SELECT j.id, d.name, j.finished_at FROM perimetro.scan_jobs j "
        "JOIN perimetro.domains d ON d.id = j.domain_id WHERE j.id = %s",
        (job,),
    ).fetchone()
    if head is None:
        raise SendError("scan desapareceu")
    counts = {
        str(r["kind"]): int(str(r["n"]))
        for r in conn.execute(
            "SELECT kind, count(*) AS n FROM perimetro.finding_events WHERE job_id = %s "
            "GROUP BY kind",
            (job,),
        ).fetchall()
    }
    items = conn.execute(
        "SELECT e.kind, f.tier, f.rule, f.cve, "
        "coalesce(a.hostname, f.hostname, dm.name) AS hostname, s.port "
        "FROM perimetro.finding_events e "
        "JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id "
        "LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id "
        "LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id "
        "LEFT JOIN perimetro.domains dm ON dm.org_id = f.org_id AND dm.id = f.domain_id "
        "WHERE e.job_id = %s ORDER BY f.tier, e.kind DESC, 5, s.port NULLS FIRST LIMIT %s",
        (job, MAX_ITEMS),
    ).fetchall()
    finished = head["finished_at"]
    return {
        "tipo": "perimetro.scan.alteracoes",
        "versao": 1,
        "scan_id": str(head["id"]),
        "dominio": str(head["name"]),
        "terminado_em": finished.isoformat() if isinstance(finished, datetime) else None,
        "novos": counts.get("novo", 0),
        "reabertos": counts.get("reaberto", 0),
        "corrigidos": counts.get("corrigido", 0),
        "achados": [
            {
                "alteracao": str(r["kind"]),
                "prioridade": str(r["tier"]),
                "regra": r["rule"],
                "cve": r["cve"],
                "ativo": _subject(r),
            }
            for r in items
        ],
        "painel": public_origin.rstrip("/") + "/",
    }


def _subject(r: dict[str, Any]) -> str:
    """nome:porta, ou só o nome nos achados de domínio (DNS e email)."""
    return str(r["hostname"]) if r["port"] is None else f"{r['hostname']}:{r['port']}"


def _as_list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def build_intel_payload(conn: Conn, version: str, public_origin: str) -> dict[str, Any]:
    """Alerta de uma atualização do KEV, sem scan: achados que passaram a P1 (ADR 0033)."""
    items = conn.execute(
        "SELECT e.kind, f.tier, f.rule, f.cve, a.hostname, s.port, f.rationale "
        "FROM perimetro.intel_events e "
        "JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id "
        "JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id "
        "JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id "
        "WHERE e.kev_version = %s ORDER BY a.hostname, s.port LIMIT %s",
        (version, MAX_ITEMS),
    ).fetchall()
    if not items:
        raise SendError("atualização do KEV sem achados")
    return {
        "tipo": "perimetro.kev.atualizacao",
        "versao": 1,
        "kev": version,
        "novos_p1": len(items),
        "achados": [
            {
                "alteracao": str(r["kind"]),
                "prioridade": str(r["tier"]),
                "regra": r["rule"],
                "cve": r["cve"],
                "ativo": _subject(r),
                "motivo": [str(x)[:300] for x in _as_list(r["rationale"])][:4],
            }
            for r in items
        ],
        "painel": public_origin.rstrip("/") + "/",
    }


def email_text(payload: dict[str, Any]) -> tuple[str, str]:
    if payload["tipo"] == "perimetro.kev.atualizacao":
        return _intel_email(payload)
    subject = (
        f"Perímetro: {payload['novos']} novos e {payload['reabertos']} reabertos "
        f"em {payload['dominio']}"
    )
    lines = [
        f"Scan {payload['scan_id']} a {payload['dominio']} terminou.",
        "",
        f"Novos: {payload['novos']}   Reabertos: {payload['reabertos']}   "
        f"Corrigidos: {payload['corrigidos']}",
        "",
    ]
    lines += [
        f"- [{i['prioridade']}] {i['alteracao']}: {i['cve'] or i['regra']} em {i['ativo']}"
        for i in payload["achados"]
    ]
    lines += ["", f"Detalhes no painel: {payload['painel']}"]
    return subject, "\n".join(lines) + "\n"


def _intel_email(payload: dict[str, Any]) -> tuple[str, str]:
    subject = f"Perímetro: {payload['novos_p1']} achados passaram a P1 (KEV {payload['kev']})"
    lines = [
        f"O catálogo CISA KEV foi atualizado ({payload['kev']}). Sem scan novo, estes "
        "achados passaram a prioridade P1:",
        "",
    ]
    for i in payload["achados"]:
        lines.append(f"- [{i['prioridade']}] {i['cve'] or i['regra']} em {i['ativo']}")
        lines += [f"    {m}" for m in i["motivo"]]
    lines += ["", f"Detalhes no painel: {payload['painel']}"]
    return subject, "\n".join(lines) + "\n"


def _deliver(conn: Conn, cfg: Config, row: dict[str, Any]) -> None:
    if row["intel_version"] is not None:
        payload = build_intel_payload(conn, str(row["intel_version"]), cfg.public_origin)
    else:
        payload = build_payload(conn, row["job_id"], cfg.public_origin)
    if row["kind"] == "webhook":
        dest = validate_webhook_url(str(row["target"]), lab=bool(cfg.lab_networks))
        ip = resolve_pinned(dest.hostname, resolve=cfg.resolve, allowed_networks=cfg.lab_networks)
        secret = open_sealed(
            cfg.unsealer, uuid.UUID(str(row["channel_id"])).bytes, row["secret_sealed"]
        )
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        cfg.webhook(dest, ip, body, secret, tls=cfg.tls)
    else:
        if cfg.smtp is None:
            raise SendError("SMTP não configurado")
        subject, text = email_text(payload)
        cfg.email(cfg.smtp, str(row["target"]), subject, text, tls=cfg.tls)


def process_one(db: Database, cfg: Config, delivery: uuid.UUID, org: uuid.UUID) -> str | None:
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT d.id, d.job_id, d.intel_version, d.attempts, c.id AS channel_id, "
            "c.kind, c.target, c.secret_sealed, c.enabled FROM perimetro.alert_deliveries d "
            "JOIN perimetro.alert_channels c ON c.org_id = d.org_id AND c.id = d.channel_id "
            "WHERE d.id = %s AND d.status = 'pendente' AND d.next_attempt <= now() "
            "FOR UPDATE OF d SKIP LOCKED",
            (delivery,),
        ).fetchone()
        if row is None:
            return None
        if not row["enabled"]:
            status, error = "falhou", "canal desativado"
        else:
            try:
                _deliver(conn, cfg, row)
                status, error = "enviado", ""
            except (UnsafeDestinationError, SendError) as exc:
                status, error = "pendente", str(exc)[:200]
            except CryptoError:
                status, error = "falhou", "segredo do webhook ilegível"
            except Exception:
                log.exception("erro inesperado num alerta")
                status, error = "pendente", "erro interno"
        attempts = int(str(row["attempts"])) + 1
        if status == "pendente" and attempts >= MAX_ATTEMPTS:
            status = "falhou"
        wait = BACKOFF[min(attempts, len(BACKOFF)) - 1]
        conn.execute(
            "UPDATE perimetro.alert_deliveries SET status = %s, attempts = %s, "
            "last_error = %s, next_attempt = now() + %s, "
            "sent_at = CASE WHEN %s = 'enviado' THEN now() END WHERE id = %s",
            (status, attempts, error, wait, status, delivery),
        )
        conn.execute(
            "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
            "VALUES (%s, %s, %s, %s)",
            (
                org,
                f"alerta.{status}",
                str(row["channel_id"]),
                json.dumps(
                    {
                        "scan": str(row["job_id"]) if row["job_id"] else None,
                        "kev": row["intel_version"],
                        "tentativa": attempts,
                        "erro": error,
                    }
                ),
            ),
        )
    log.info("alerta tratado", extra={"entrega": str(delivery), "estado": status, "erro": error})
    return status


def run_once(db: Database, cfg: Config, limit: int = 20) -> int:
    with db.identity() as conn:
        due = conn.execute(
            "SELECT delivery_id, org_id FROM perimetro.due_deliveries(%s)", (limit,)
        ).fetchall()
    for r in due:
        process_one(db, cfg, uuid.UUID(str(r["delivery_id"])), uuid.UUID(str(r["org_id"])))
    return len(due)


def _secret(path_var: str) -> str | None:
    path = os.environ.get(path_var)
    return Path(path).read_text().strip() if path else None


def load_config() -> Config:  # pragma: no cover - lido no arranque do contentor
    raw = load_pem_private_key(
        Path(os.environ["PERIMETRO_ALERT_KEY_FILE"]).read_bytes(), password=None
    )
    if not isinstance(raw, X25519PrivateKey):
        raise TypeError("a chave dos alertas tem de ser X25519")
    tls = ssl.create_default_context()
    lab: tuple[IPNetwork, ...] = ()
    if os.environ.get("PERIMETRO_ALLOW_LAB") == "1":
        lab = tuple(
            ipaddress.ip_network(n.strip())
            for n in os.environ.get("PERIMETRO_LAB_ALERT_NETWORKS", "").split(",")
            if n.strip()
        )
        ca = os.environ.get("PERIMETRO_LAB_CA_FILE")
        if ca:
            tls.load_verify_locations(ca)
    smtp = None
    if os.environ.get("PERIMETRO_SMTP_HOST"):
        smtp = SmtpConfig(
            host=os.environ["PERIMETRO_SMTP_HOST"],
            port=int(os.environ.get("PERIMETRO_SMTP_PORT", "587")),
            sender=os.environ["PERIMETRO_SMTP_FROM"],
            username=os.environ.get("PERIMETRO_SMTP_USER") or None,
            password=_secret("PERIMETRO_SMTP_PASSWORD_FILE"),
            starttls=not (lab and os.environ.get("PERIMETRO_LAB_SMTP_PLAIN") == "1"),
        )
    return Config(
        unsealer=raw,
        public_origin=os.environ["PERIMETRO_PUBLIC_ORIGIN"],
        tls=tls,
        smtp=smtp,
        lab_networks=lab,
    )


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    setup_logging()
    # O httpx regista o URL completo de cada pedido; em muitos webhooks o caminho é uma
    # credencial (Slack, Teams). Só avisos e erros dele chegam aos registos.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    cfg = load_config()
    db = Database(db_dsn(), max_size=2)
    db.open()
    log.info("serviço de alertas pronto", extra={"lab": bool(cfg.lab_networks)})
    while True:
        if run_once(db, cfg) == 0:
            time.sleep(5)


if __name__ == "__main__":  # pragma: no cover
    main()
