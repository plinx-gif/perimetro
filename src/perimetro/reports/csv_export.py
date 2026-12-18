"""Exportação CSV dos achados.

* Todos os campos passam por ``csv_safe`` (OWASP CSV Injection): um valor controlado
  pelo alvo, como um banner ``=HYPERLINK(...)``, nunca chega a ser fórmula.
* Todos os campos vão entre aspas (``QUOTE_ALL``): separadores, aspas e quebras de linha
  num campo não partem a estrutura.
* Separador ``;`` e BOM UTF-8: é o que o Excel em português abre sem assistente.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime

from perimetro.core.sanitize import csv_safe
from perimetro.reports.compliance import mapping
from perimetro.reports.data import Export, FindingRow

HEADER = (
    "prioridade",
    "pontuacao",
    "kev",
    "epss",
    "cvss",
    "cve",
    "regra",
    "confianca",
    "estado",
    "host",
    "ip",
    "porta",
    "protocolo",
    "servico",
    "produto",
    "versao",
    "primeira_detecao",
    "ultima_detecao",
    "iso27001",  # controlos do Anexo A postos em causa (ADR 0037)
    "nis2",  # medidas do art. 21.º, n.º 2, da Diretiva NIS2 (DL 125/2025)
    "prazo",  # data-limite pela prioridade, só em aberto (ADR 0039)
    "fora_do_prazo",
    "criticidade",  # contexto do ativo (ADR 0045)
    "dono",
    "justificacao",  # do risco aceite ou do falso positivo
    "aceite_ate",
)


def _fields(r: FindingRow, now: datetime) -> tuple[object, ...]:
    return (
        r.tier,
        r.score,
        "sim" if r.kev else "nao",
        "" if r.epss is None else r.epss,
        "" if r.cvss is None else r.cvss,
        r.cve or "",
        r.rule or "",
        r.confidence,
        r.status,
        r.hostname,
        r.ip,
        "" if r.port is None else r.port,
        r.protocol,
        r.service,
        r.product,
        r.version,
        r.first_seen.isoformat(timespec="seconds"),
        r.last_seen.isoformat(timespec="seconds"),
        (m := mapping(r.cve, r.rule, r.kev)).iso_text(),
        m.nis2_text(),
        "" if r.due is None else r.due.isoformat(timespec="seconds"),
        "sim" if r.due is not None and r.due < now else "nao",
        r.criticality,
        r.owner,
        r.decision_why,
        "" if r.decision_until is None else r.decision_until.isoformat(timespec="seconds"),
    )


def render_csv(export: Export) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, delimiter=";", quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow([csv_safe(h) for h in HEADER])
    for row in export.rows:
        writer.writerow([csv_safe(v) for v in _fields(row, export.generated_at)])
    if export.truncated:
        writer.writerow([csv_safe(f"# truncado: só as primeiras {len(export.rows)} linhas")])
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")
