"""Gravação dos achados de DNS e email (ADR 0034).

Corre no orquestrador, na transação da organização, ligado ao scan que o pediu: os
achados entram nas diferenças desse scan (novo, reaberto, corrigido) e nos alertas.

Uma família de verificações só fecha achados ("corrigido") quando foi conclusiva neste
scan. Decisões de pessoas (risco aceite, falso positivo) não mudam.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass

from perimetro.db.session import Conn
from perimetro.dnscheck.checks import DnsIssue, Report, family

SCORE = {"P1": 90.0, "P2": 70.0, "P3": 50.0, "P4": 30.0}
DEADLINE = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}


@dataclass(frozen=True, slots=True)
class Stored:
    open: int
    new: int
    fixed: int


def dedup_key(org: uuid.UUID, domain_id: uuid.UUID, issue: DnsIssue) -> str:
    raw = "|".join(map(str, (org, domain_id, issue.rule, issue.hostname or "", "dns")))
    return hashlib.sha256(raw.encode()).hexdigest()


def rationale(issue: DnsIssue) -> list[str]:
    return [issue.title + ".", issue.detail, f"Correção: {issue.fix}"]


_UPSERT = """
INSERT INTO perimetro.findings AS f (org_id, domain_id, hostname, dedup_key, rule,
    confidence, tier, score, rationale, source_tool)
VALUES (%(org)s, %(domain)s, %(host)s, %(dedup)s, %(rule)s, 'validado', %(tier)s,
    %(score)s, %(why)s, 'dns')
ON CONFLICT (org_id, dedup_key) DO UPDATE SET
    last_seen = now(), tier = EXCLUDED.tier, score = EXCLUDED.score,
    rationale = EXCLUDED.rationale,
    status = CASE WHEN f.status = 'corrigido' THEN 'reaberto' ELSE f.status END
RETURNING f.id
"""


def _event(conn: Conn, org: uuid.UUID, job: uuid.UUID, finding: object, kind: str) -> None:
    conn.execute(
        "INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind) "
        "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
        (org, job, finding, kind),
    )


def record(
    conn: Conn, org: uuid.UUID, job: uuid.UUID, domain_id: uuid.UUID, report: Report
) -> Stored:
    seen: set[object] = set()
    new = 0
    for issue in report.issues:
        dedup = dedup_key(org, domain_id, issue)
        before = conn.execute(
            "SELECT status FROM perimetro.findings WHERE org_id = %s AND dedup_key = %s FOR UPDATE",
            (org, dedup),
        ).fetchone()
        row = conn.execute(
            _UPSERT,
            {
                "org": org,
                "domain": domain_id,
                "host": issue.hostname,
                "dedup": dedup,
                "rule": issue.rule,
                "tier": issue.tier,
                "score": SCORE[issue.tier],
                "why": json.dumps(rationale(issue), ensure_ascii=False),
            },
        ).fetchone()
        if row is None:  # pragma: no cover - o RETURNING devolve sempre a linha
            continue
        seen.add(row["id"])
        conn.execute(
            "INSERT INTO perimetro.finding_observations (org_id, job_id, finding_id) "
            "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (org, job, row["id"]),
        )
        if before is None:
            new += 1
            _event(conn, org, job, row["id"], "novo")
        elif before["status"] == "corrigido":
            _event(conn, org, job, row["id"], "reaberto")
    fixed = 0
    for r in conn.execute(
        "SELECT id, rule FROM perimetro.findings WHERE domain_id = %s AND source_tool = 'dns' "
        "AND status IN ('aberto', 'reaberto')",
        (domain_id,),
    ).fetchall():
        fam = family(str(r["rule"]))
        if r["id"] in seen or fam is None or fam not in report.conclusive:
            continue
        conn.execute("UPDATE perimetro.findings SET status = 'corrigido' WHERE id = %s", (r["id"],))
        _event(conn, org, job, r["id"], "corrigido")
        fixed += 1
    return Stored(len(seen), new, fixed)
