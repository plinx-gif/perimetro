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
from datetime import UTC, date, datetime, timedelta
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
from perimetro.reports.remediation import remedy_for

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


def month_start(day: date) -> date:
    return day.replace(day=1)


def previous_month(day: date) -> date:
    """Primeiro dia do mês anterior ao de ``day``: o mês que o resumo cobre."""
    return month_start(month_start(day) - timedelta(days=1))


def enqueue_monthly(db: Database, today: date) -> int:
    """Põe o resumo do mês anterior na caixa de saída de cada canal ativo (ADR 0039).

    Idempotente: UNIQUE (org, canal, mês). Canais criados depois desse mês não recebem
    o resumo de um mês em que não existiam. Corre por organização, sob RLS.
    """
    period = previous_month(today)
    with db.identity() as conn:
        orgs = [r["org_id"] for r in conn.execute("SELECT org_id FROM perimetro.monthly_orgs()")]
    queued = 0
    for org in orgs:
        with db.tenant(uuid.UUID(str(org))) as conn:
            cur = conn.execute(
                "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, period) "
                "SELECT org_id, id, %s FROM perimetro.alert_channels "
                "WHERE enabled AND created_at < %s ON CONFLICT DO NOTHING",
                (period, month_start(today)),
            )
            queued += cur.rowcount
    return queued


def week_start(day: date) -> date:
    """Segunda-feira da semana ISO de ``day``."""
    return day - timedelta(days=day.weekday())


def enqueue_weekly(db: Database, today: date) -> int:
    """Põe o resumo semanal na caixa de saída de cada canal ativo (ADR 0046).

    Idempotente: UNIQUE (org, canal, semana). Um canal criado a meio da semana recebe o
    primeiro resumo na segunda-feira seguinte.
    """
    week = week_start(today)
    with db.identity() as conn:
        orgs = [r["org_id"] for r in conn.execute("SELECT org_id FROM perimetro.monthly_orgs()")]
    queued = 0
    for org in orgs:
        with db.tenant(uuid.UUID(str(org))) as conn:
            cur = conn.execute(
                "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, week) "
                "SELECT org_id, id, %s FROM perimetro.alert_channels "
                "WHERE enabled AND created_at < %s ON CONFLICT DO NOTHING",
                (week, week),
            )
            queued += cur.rowcount
    return queued


MAX_ACTIONS = 3

# Achados em aberto agrupados pelo que se corrige de uma vez (a mesma CVE ou regra): os
# fora do prazo primeiro, depois a prioridade, o KEV e a pontuação.
_ACTIONS = """
WITH abertos AS (
    SELECT f.tier, f.score, f.rule, f.cve, f.kev_version,
           coalesce(a.hostname, f.hostname, dm.name) AS hostname, dm.name AS dominio,
           op.aberto_desde + perimetro.tier_deadline(f.tier) < now() AS atrasado
    FROM perimetro.findings f
    LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
    LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    JOIN perimetro.domains dm
      ON dm.org_id = f.org_id AND dm.id = coalesce(a.domain_id, f.domain_id)
    CROSS JOIN LATERAL (
        SELECT perimetro.finding_opened_at(f.org_id, f.id, f.first_seen) AS aberto_desde
    ) op
    WHERE f.status IN ('aberto', 'reaberto')
)
SELECT coalesce(cve, rule, '') AS chave, min(cve) AS cve, min(rule) AS rule,
       min(tier) AS tier, max(score) AS score, bool_or(kev_version IS NOT NULL) AS kev,
       bool_or(atrasado) AS atrasado, count(DISTINCT hostname) AS n,
       (array_agg(DISTINCT hostname ORDER BY hostname))[1:5] AS nomes, min(dominio) AS dominio
FROM abertos
GROUP BY 1
ORDER BY bool_or(atrasado) DESC, min(tier), bool_or(kev_version IS NOT NULL) DESC,
         max(score) DESC, 1
LIMIT %s
"""


def _action(r: dict[str, Any]) -> dict[str, Any]:
    names = [str(x) for x in _as_list(r["nomes"])]
    fix = remedy_for(
        r["rule"], r["cve"], kev=bool(r["kev"]), host=names[0], dominio=str(r["dominio"])
    )
    others = int(str(r["n"])) - len(names)
    return {
        "titulo": fix.titulo if fix else f"Corrigir {r['cve'] or r['rule']}",
        "prioridade": str(r["tier"]),
        "cve": r["cve"],
        "regra": r["rule"],
        "kev": bool(r["kev"]),
        "fora_do_prazo": bool(r["atrasado"]),
        "ativos": names,
        "mais_ativos": others,
    }


def build_weekly_payload(conn: Conn, week: date, public_origin: str) -> dict[str, Any]:
    """As três ações da semana e os números da semana anterior (ADR 0046)."""
    end = datetime(week.year, week.month, week.day, tzinfo=UTC)
    start = end - timedelta(days=7)
    org = conn.execute(
        "SELECT name FROM perimetro.organizations WHERE id = perimetro.current_org()"
    ).fetchone()
    if org is None:
        raise SendError("organização desapareceu")
    open_by_tier = {
        str(r["tier"]): int(str(r["n"]))
        for r in conn.execute(
            "SELECT tier, count(*) AS n FROM perimetro.findings "
            "WHERE status IN ('aberto', 'reaberto') GROUP BY tier"
        ).fetchall()
    }
    events = {str(r["kind"]): r for r in conn.execute(_MONTH_EVENTS, {"start": start, "end": end})}
    overdue = conn.execute(_OVERDUE).fetchall()
    iso = week.isocalendar()
    return {
        "tipo": "perimetro.resumo.semanal",
        "versao": 1,
        "semana": f"{iso.year}-W{iso.week:02d}",
        "organizacao": str(org["name"]),
        "acoes": [_action(r) for r in conn.execute(_ACTIONS, (MAX_ACTIONS,)).fetchall()],
        "abertos": {t: open_by_tier.get(t, 0) for t in ("P1", "P2", "P3", "P4")},
        "prazo_ultrapassado": len(overdue),
        "novos_na_semana": int(str(events["novo"]["n"])) if "novo" in events else 0,
        "corrigidos_na_semana": (
            int(str(events["corrigido"]["n"])) if "corrigido" in events else 0
        ),
        "painel": public_origin.rstrip("/") + "/",
    }


def _weekly_email(payload: dict[str, Any]) -> tuple[str, str]:
    open_ = payload["abertos"]
    actions = payload["acoes"]
    subject = (
        f"Perímetro: {len(actions)} ações para a semana {payload['semana']} "
        f"({sum(open_.values())} em aberto, {payload['prazo_ultrapassado']} fora do prazo)"
    )
    lines = [f"Resumo semanal de {payload['organizacao']}, semana {payload['semana']}.", ""]
    if actions:
        lines.append("Se esta semana só fizer três coisas:")
        for i, a in enumerate(actions, 1):
            where = ", ".join(a["ativos"])
            if a["mais_ativos"]:
                where += f" e mais {a['mais_ativos']}"
            late = " (fora do prazo)" if a["fora_do_prazo"] else ""
            lines.append(f"{i}. [{a['prioridade']}] {a['titulo']}{late}")
            lines.append(f"   {a['cve'] or a['regra']} em {where}")
        lines += ["", "A configuração pronta a aplicar está no painel, em cada achado.", ""]
    else:
        lines += ["Nada em aberto. Bom trabalho.", ""]
    lines += [
        "Em aberto: " + "   ".join(f"{t}: {n}" for t, n in open_.items()),
        f"Fora do prazo: {payload['prazo_ultrapassado']}",
        f"Na semana passada: {payload['novos_na_semana']} novos, "
        f"{payload['corrigidos_na_semana']} corrigidos",
        "",
        f"Detalhes no painel: {payload['painel']}",
    ]
    return subject, "\n".join(lines) + "\n"


_MONTH_EVENTS = """
SELECT e.kind, count(*) AS n,
       percentile_cont(0.5) WITHIN GROUP (
           ORDER BY extract(epoch FROM e.at - f.first_seen) / 86400) AS mediana
FROM perimetro.finding_events e
JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id
WHERE e.at >= %(start)s AND e.at < %(end)s
GROUP BY e.kind
"""

# Achados em aberto com o prazo da prioridade ultrapassado, os mais atrasados primeiro.
_OVERDUE = """
SELECT f.tier, f.rule, f.cve, coalesce(a.hostname, f.hostname, dm.name) AS hostname, s.port,
       floor(extract(epoch FROM now() - (op.aberto_desde + perimetro.tier_deadline(f.tier)))
             / 86400)::int AS dias
FROM perimetro.findings f
LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
LEFT JOIN perimetro.domains dm ON dm.org_id = f.org_id AND dm.id = f.domain_id
CROSS JOIN LATERAL (
    SELECT perimetro.finding_opened_at(f.org_id, f.id, f.first_seen) AS aberto_desde
) op
WHERE f.status IN ('aberto', 'reaberto')
  AND op.aberto_desde + perimetro.tier_deadline(f.tier) < now()
ORDER BY f.tier, 6 DESC, 4, s.port NULLS FIRST
"""


def build_monthly_payload(conn: Conn, period: date, public_origin: str) -> dict[str, Any]:
    """Resumo do mês: o que está em aberto, o que passou do prazo, o que entrou e o que
    foi corrigido nesse mês, e o tempo mediano de correção (ADR 0039)."""
    start = datetime(period.year, period.month, 1, tzinfo=UTC)
    end_day = month_start(period + timedelta(days=32))
    end = datetime(end_day.year, end_day.month, 1, tzinfo=UTC)
    org = conn.execute(
        "SELECT name FROM perimetro.organizations WHERE id = perimetro.current_org()"
    ).fetchone()
    if org is None:
        raise SendError("organização desapareceu")
    open_by_tier = {
        str(r["tier"]): int(str(r["n"]))
        for r in conn.execute(
            "SELECT tier, count(*) AS n FROM perimetro.findings "
            "WHERE status IN ('aberto', 'reaberto') GROUP BY tier"
        ).fetchall()
    }
    events = {str(r["kind"]): r for r in conn.execute(_MONTH_EVENTS, {"start": start, "end": end})}
    overdue = conn.execute(_OVERDUE).fetchall()
    fixed = events.get("corrigido")
    median = None if fixed is None or fixed["mediana"] is None else float(str(fixed["mediana"]))
    return {
        "tipo": "perimetro.resumo.mensal",
        "versao": 1,
        "mes": period.strftime("%Y-%m"),
        "organizacao": str(org["name"]),
        "abertos": {t: open_by_tier.get(t, 0) for t in ("P1", "P2", "P3", "P4")},
        "prazo_ultrapassado": len(overdue),
        "novos_no_mes": int(str(events["novo"]["n"])) if "novo" in events else 0,
        "reabertos_no_mes": int(str(events["reaberto"]["n"])) if "reaberto" in events else 0,
        "corrigidos_no_mes": 0 if fixed is None else int(str(fixed["n"])),
        "dias_medianos_ate_corrigir": None if median is None else round(median, 1),
        "atrasados": [
            {
                "prioridade": str(r["tier"]),
                "regra": r["rule"],
                "cve": r["cve"],
                "ativo": _subject(r),
                "dias_de_atraso": int(str(r["dias"])),
            }
            for r in overdue[:MAX_ITEMS]
        ],
        "painel": public_origin.rstrip("/") + "/",
    }


def _monthly_email(payload: dict[str, Any]) -> tuple[str, str]:
    open_ = payload["abertos"]
    subject = (
        f"Perímetro: resumo de {payload['mes']} ({sum(open_.values())} em aberto, "
        f"{payload['prazo_ultrapassado']} fora do prazo)"
    )
    median = payload["dias_medianos_ate_corrigir"]
    lines = [
        f"Resumo mensal de {payload['organizacao']}, {payload['mes']}.",
        "",
        "Em aberto: " + "   ".join(f"{t}: {n}" for t, n in open_.items()),
        f"Fora do prazo: {payload['prazo_ultrapassado']}",
        f"No mês: {payload['novos_no_mes']} novos, {payload['reabertos_no_mes']} reabertos, "
        f"{payload['corrigidos_no_mes']} corrigidos",
        "Tempo mediano até corrigir: "
        + ("sem correções no mês" if median is None else f"{median} dias"),
        "",
    ]
    if payload["atrasados"]:
        lines.append("Fora do prazo (P1 3 dias, P2 7, P3 30, P4 90):")
        lines += [
            f"- [{i['prioridade']}] {i['cve'] or i['regra']} em {i['ativo']}, "
            f"{i['dias_de_atraso']} dias de atraso"
            for i in payload["atrasados"]
        ]
        lines.append("")
    lines.append(f"Detalhes no painel: {payload['painel']}")
    return subject, "\n".join(lines) + "\n"


def email_text(payload: dict[str, Any]) -> tuple[str, str]:
    if payload["tipo"] == "perimetro.kev.atualizacao":
        return _intel_email(payload)
    if payload["tipo"] == "perimetro.resumo.mensal":
        return _monthly_email(payload)
    if payload["tipo"] == "perimetro.resumo.semanal":
        return _weekly_email(payload)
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
    elif row["period"] is not None:
        payload = build_monthly_payload(conn, row["period"], cfg.public_origin)
    elif row["week"] is not None:
        payload = build_weekly_payload(conn, row["week"], cfg.public_origin)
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
            "SELECT d.id, d.job_id, d.intel_version, d.period, d.week, d.attempts, "
            "c.id AS channel_id, "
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
                        "mes": str(row["period"]) if row["period"] else None,
                        "semana": str(row["week"]) if row["week"] else None,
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
    next_monthly = 0.0
    while True:
        if time.monotonic() >= next_monthly:  # uma vez por hora chega: é idempotente
            try:
                enqueue_monthly(db, datetime.now(UTC).date())
                enqueue_weekly(db, datetime.now(UTC).date())
            except Exception:
                log.exception("erro ao pôr os resumos na fila")
            next_monthly = time.monotonic() + 3600
        if run_once(db, cfg) == 0:
            time.sleep(5)


if __name__ == "__main__":  # pragma: no cover
    main()
