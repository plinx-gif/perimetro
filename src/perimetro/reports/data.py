"""Leitura dos achados a exportar.

A consulta corre dentro da transação RLS da organização: só devolve linhas do tenant
corrente, mesmo que a consulta tivesse um erro. As provas (cifradas) nunca são
exportadas; ficam disponíveis só no detalhe de cada achado.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from perimetro.db.session import Conn

MAX_EXPORT_ROWS = 10_000

_QUERY = """
SELECT f.tier, f.score, f.cve, f.rule, f.confidence, f.status, f.epss, f.cvss,
       f.kev_version, f.first_seen, f.last_seen,
       coalesce(a.hostname, f.hostname, dm.name) AS hostname,
       coalesce(host(a.ip), '') AS ip, s.port, coalesce(s.protocol, 'dns') AS protocol,
       coalesce(s.service, 'dns') AS service, coalesce(s.product, '') AS product,
       coalesce(s.version, '') AS version,
       CASE WHEN f.status IN ('aberto', 'reaberto')
            THEN perimetro.finding_opened_at(f.org_id, f.id, f.first_seen)
                 + perimetro.tier_deadline(f.tier) END AS due,
       coalesce(ac.criticality, 'normal') AS criticality, coalesce(ac.owner, '') AS owner,
       coalesce(dm.name, '') AS domain,
       coalesce(dc.justification, '') AS decision_why, dc.expires_at AS decision_until
FROM perimetro.findings f
LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
LEFT JOIN perimetro.domains dm
       ON dm.org_id = f.org_id AND dm.id = coalesce(a.domain_id, f.domain_id)
LEFT JOIN perimetro.asset_context ac
       ON ac.org_id = f.org_id AND ac.hostname = coalesce(a.hostname, f.hostname, dm.name)
LEFT JOIN perimetro.finding_decisions dc
       ON dc.org_id = f.org_id AND dc.finding_id = f.id AND dc.ended_at IS NULL
ORDER BY f.tier, f.score DESC, 12, s.port NULLS FIRST, f.id
LIMIT %s
"""


@dataclass(frozen=True, slots=True)
class FindingRow:
    tier: str
    score: Decimal
    cve: str | None
    rule: str | None
    confidence: str
    status: str
    epss: Decimal | None
    cvss: Decimal | None
    kev: bool
    first_seen: datetime
    last_seen: datetime
    hostname: str
    ip: str
    port: int | None  # None: achado do domínio (DNS e email, ADR 0034)
    protocol: str
    service: str
    product: str
    version: str
    due: datetime | None = None  # prazo da prioridade; só em aberto (ADR 0039)
    criticality: str = "normal"  # contexto do ativo (ADR 0045)
    owner: str = ""
    decision_why: str = ""  # justificação do risco aceite ou do falso positivo
    decision_until: datetime | None = None  # fim do risco aceite
    domain: str = ""  # domínio a que o nome pertence (para as receitas de DNS)


@dataclass(frozen=True, slots=True)
class Export:
    organization: str
    generated_at: datetime
    rows: tuple[FindingRow, ...]
    truncated: bool


def _row(r: dict[str, Any]) -> FindingRow:
    return FindingRow(
        tier=str(r["tier"]),
        score=Decimal(r["score"]),
        cve=r["cve"],
        rule=r["rule"],
        confidence=str(r["confidence"]),
        status=str(r["status"]),
        epss=r["epss"],
        cvss=r["cvss"],
        kev=r["kev_version"] is not None,
        first_seen=r["first_seen"],
        last_seen=r["last_seen"],
        hostname=str(r["hostname"]),
        ip=str(r["ip"]),
        port=int(r["port"]) if r["port"] is not None else None,
        protocol=str(r["protocol"]),
        service=str(r["service"]),
        product=str(r["product"]),
        version=str(r["version"]),
        due=r["due"],
        criticality=str(r["criticality"]),
        owner=str(r["owner"]),
        decision_why=str(r["decision_why"]),
        decision_until=r["decision_until"],
        domain=str(r["domain"]),
    )


def load_export(conn: Conn, limit: int = MAX_EXPORT_ROWS) -> Export:
    org = conn.execute(
        "SELECT name, now() AS at FROM perimetro.organizations WHERE id = perimetro.current_org()"
    ).fetchone()
    if org is None:
        raise LookupError("organização não encontrada no contexto RLS")
    rows = conn.execute(_QUERY, (limit + 1,)).fetchall()
    generated_at = org["at"]
    if not isinstance(generated_at, datetime):
        generated_at = datetime.now(UTC)
    return Export(
        organization=str(org["name"]),
        generated_at=generated_at,
        rows=tuple(_row(r) for r in rows[:limit]),
        truncated=len(rows) > limit,
    )
