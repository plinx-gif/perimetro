"""Reavaliação diária sem scan novo (ADR 0033).

Quando o KEV ou o EPSS mudam, as prioridades dos achados já conhecidos mudam também. Um
FortiGate que ontem tinha só vulnerabilidades antigas pode hoje ter uma nova no KEV: o
cliente tem de saber hoje, não no próximo scan agendado.

Corre com o papel ``perimetro_intel``, organização a organização, sob RLS. Regras:

* Só mexe em achados ``aberto`` ou ``reaberto``. Decisões de pessoas (risco aceite, falso
  positivo) e achados corrigidos nunca mudam aqui: só um scan os reabre.
* Achados por CVE: atualiza KEV, EPSS, prioridade e justificação.
* Produtos de borda: cria ou atualiza o achado ``produto_borda_kev`` dos serviços vistos
  nos últimos 30 dias.
* Cada achado que passa a P1 por causa desta versão do KEV fica em ``intel_events`` e
  cada canal de alertas ativo recebe uma entrega (uma por versão do KEV).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import date

from perimetro.db.session import Conn
from perimetro.intel import edge
from perimetro.intel.edge import KevRecord
from perimetro.intel.scoring import Confidence, FindingInput, exposure_for_port, prioritize
from perimetro.intel.store import cve_intel

SERVICE_MAX_AGE_DAYS = 30


@dataclass(frozen=True, slots=True)
class Outcome:
    updated: int = 0
    created: int = 0
    events: int = 0
    alerts: int = 0


_OPEN_CVE_FINDINGS = """
SELECT f.id, f.cve, f.confidence, f.cvss, f.cvss_version, f.kev_version, f.tier, s.port
FROM perimetro.findings f
JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
WHERE f.cve IS NOT NULL AND f.status IN ('aberto', 'reaberto')
"""

_RECENT_SERVICES = """
SELECT s.id, s.port, s.product, s.version, s.cpes, a.hostname, host(a.ip) AS ip
FROM perimetro.services s
JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
WHERE s.last_seen > now() - make_interval(days => %s) AND s.product <> ''
"""

# Um produto já corrigido, aceite ou marcado como falso positivo fica como está: só um
# scan o reabre. Devolve a prioridade anterior para saber se passou a P1.
_UPSERT_EDGE = """
WITH prev AS (
    SELECT tier FROM perimetro.findings WHERE org_id = %(org)s AND dedup_key = %(dedup)s
)
INSERT INTO perimetro.findings AS f (org_id, service_id, dedup_key, rule, confidence, tier,
    score, rationale, kev_version, source_tool)
VALUES (%(org)s, %(service)s, %(dedup)s, %(rule)s, 'potencial', %(tier)s, %(score)s,
    %(rationale)s, %(kev)s, 'nmap')
ON CONFLICT (org_id, dedup_key) DO UPDATE SET
    tier = EXCLUDED.tier, score = EXCLUDED.score, rationale = EXCLUDED.rationale,
    kev_version = EXCLUDED.kev_version
WHERE f.status IN ('aberto', 'reaberto')
RETURNING f.id, (SELECT tier FROM prev) AS previous_tier
"""


def _event(conn: Conn, org: uuid.UUID, finding: object, version: str, kind: str) -> int:
    row = conn.execute(
        "INSERT INTO perimetro.intel_events (org_id, finding_id, kev_version, kind) "
        "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id",
        (org, finding, version, kind),
    ).fetchone()
    return 0 if row is None else 1


def _cve_findings(conn: Conn, org: uuid.UUID, version: str | None) -> tuple[int, int]:
    updated = events = 0
    for r in conn.execute(_OPEN_CVE_FINDINGS).fetchall():
        intel = cve_intel(conn, str(r["cve"]), version)
        cvss = float(str(r["cvss"])) if r["cvss"] is not None else None
        priority = prioritize(
            FindingInput(
                cve=str(r["cve"]),
                exposure=exposure_for_port(int(str(r["port"]))),
                confidence=Confidence(str(r["confidence"])),
                in_kev=intel.in_kev,
                kev_date_added=intel.kev_date_added,
                kev_ransomware=intel.kev_ransomware,
                epss=intel.epss,
                cvss=cvss,
                cvss_version=str(r["cvss_version"]) if r["cvss_version"] else None,
            )
        )
        conn.execute(
            "UPDATE perimetro.findings SET tier = %s, score = %s, rationale = %s, "
            "kev_version = %s, epss = %s, epss_date = %s WHERE id = %s",
            (
                priority.tier,
                priority.score,
                json.dumps(list(priority.rationale)),
                intel.kev_version,
                intel.epss,
                intel.epss_date,
                r["id"],
            ),
        )
        updated += 1
        newly_kev = intel.in_kev and r["kev_version"] is None
        if newly_kev and version is not None:
            events += _event(conn, org, r["id"], version, "kev_novo")
    return updated, events


def _edge_findings(
    conn: Conn, org: uuid.UUID, version: str, kev: tuple[KevRecord, ...], today: date
) -> tuple[int, int, int]:
    updated = created = events = 0
    for s in conn.execute(_RECENT_SERVICES, (SERVICE_MAX_AGE_DAYS,)).fetchall():
        cpes = s["cpes"] if isinstance(s["cpes"], list) else []
        text = edge.service_text(str(s["product"]), str(s["version"]), map(str, cpes))
        found = edge.match(text, kev)
        if found is None:
            continue
        priority = edge.prioritize_edge(found, today)
        port = int(str(s["port"]))
        row = conn.execute(
            _UPSERT_EDGE,
            {
                "org": org,
                "service": s["id"],
                "dedup": edge.dedup_key(
                    org, str(s["hostname"]), str(s["ip"]), port, found.product.key
                ),
                "rule": edge.RULE,
                "tier": priority.tier,
                "score": priority.score,
                "rationale": json.dumps(list(priority.rationale)),
                "kev": version,
            },
        ).fetchone()
        if row is None:  # achado fechado por uma pessoa ou por um scan: fica como está
            continue
        previous = row["previous_tier"]
        if previous is None:
            created += 1
        else:
            updated += 1
        if priority.tier == "P1" and previous != "P1":
            events += _event(conn, org, row["id"], version, "produto_kev")
    return updated, created, events


def _queue_alerts(conn: Conn, org: uuid.UUID, version: str) -> int:
    # Sem RETURNING: o papel do intel só insere entregas, não as lê.
    cur = conn.execute(
        "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, intel_version) "
        "SELECT org_id, id, %s FROM perimetro.alert_channels WHERE enabled "
        "ON CONFLICT DO NOTHING",
        (version,),
    )
    return max(cur.rowcount, 0)


def reevaluate_org(
    conn: Conn,
    org: uuid.UUID,
    version: str | None,
    kev: tuple[KevRecord, ...],
    today: date,
) -> Outcome:
    """Reavalia uma organização. ``conn`` já tem a organização na transação."""
    updated, events = _cve_findings(conn, org, version)
    created = 0
    if version is not None and kev:
        more, created, more_events = _edge_findings(conn, org, version, kev, today)
        updated += more
        events += more_events
    alerts = _queue_alerts(conn, org, version) if events and version else 0
    if events or created:
        conn.execute(
            "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
            "VALUES (%s, 'intel.reavaliacao', %s, %s)",
            (
                org,
                version,
                json.dumps(
                    {
                        "atualizados": updated,
                        "criados": created,
                        "novos_p1": events,
                        "alertas": alerts,
                    }
                ),
            ),
        )
    return Outcome(updated, created, events, alerts)
