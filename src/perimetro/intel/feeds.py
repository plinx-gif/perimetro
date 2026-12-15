"""Validação dos feeds CISA KEV (JSON) e FIRST EPSS (CSV).

Um feed envenenado ou corrompido mudaria prioridades em todos os clientes. Por isso:
esquema estrito, contagem coerente, limites de tamanho e recusa de atualizações com
variação anómala face à versão anterior (que se mantém em uso).
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from perimetro.core.errors import FeedValidationError

CVE_RE = r"^CVE-\d{4}-\d{4,7}$"
MAX_FEED_BYTES = 64 * 1024 * 1024
MAX_KEV_DROP_RATIO = 0.01
MAX_EPSS_DROP_RATIO = 0.05


class KevEntry(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    cveID: Annotated[str, Field(pattern=CVE_RE)]  # noqa: N815 - nome do campo no feed
    dateAdded: date  # noqa: N815
    knownRansomwareCampaignUse: Literal["Known", "Unknown"] = "Unknown"  # noqa: N815


class KevCatalog(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    catalogVersion: Annotated[str, Field(min_length=1, max_length=32)]  # noqa: N815
    dateReleased: str  # noqa: N815
    count: Annotated[int, Field(ge=1)]
    vulnerabilities: list[KevEntry]


def parse_kev(raw: bytes, previous_count: int | None = None) -> KevCatalog:
    if len(raw) > MAX_FEED_BYTES:
        raise FeedValidationError("feed KEV acima do limite")
    try:
        catalog = KevCatalog.model_validate(json.loads(raw))
    except (ValueError, ValidationError, RecursionError) as exc:
        raise FeedValidationError(f"feed KEV inválido: {exc}") from exc
    if catalog.count != len(catalog.vulnerabilities):
        raise FeedValidationError("contagem do KEV não coincide com as entradas")
    ids = [v.cveID for v in catalog.vulnerabilities]
    if len(set(ids)) != len(ids):
        raise FeedValidationError("CVE repetidas no KEV")
    if previous_count and catalog.count < previous_count * (1 - MAX_KEV_DROP_RATIO):
        raise FeedValidationError("o KEV perdeu demasiadas entradas: atualização recusada")
    return catalog


_EPSS_HEADER_RE = re.compile(r"^#model_version:[\w.\-]+,score_date:\d{4}-\d{2}-\d{2}")


def parse_epss_csv(raw: bytes, previous_count: int | None = None) -> dict[str, float]:
    """Lê o CSV diário do EPSS (já descomprimido). Devolve {CVE: probabilidade}."""
    if len(raw) > MAX_FEED_BYTES:
        raise FeedValidationError("feed EPSS acima do limite")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FeedValidationError("EPSS não está em UTF-8") from exc
    lines = text.splitlines()
    if not lines or not _EPSS_HEADER_RE.match(lines[0]):
        raise FeedValidationError("cabeçalho do EPSS inesperado")
    reader = csv.DictReader(io.StringIO("\n".join(lines[1:])))
    if reader.fieldnames is None or reader.fieldnames[:2] != ["cve", "epss"]:
        raise FeedValidationError("colunas do EPSS inesperadas")
    scores: dict[str, float] = {}
    cve_re = re.compile(CVE_RE)
    for row in reader:
        cve = row.get("cve") or ""
        if not cve_re.match(cve):
            raise FeedValidationError(f"CVE inválida no EPSS: {cve[:32]!r}")
        try:
            value = float(row.get("epss") or "")
        except ValueError as exc:
            raise FeedValidationError("valor EPSS não numérico") from exc
        if not 0 <= value <= 1:
            raise FeedValidationError("valor EPSS fora de [0, 1]")
        scores[cve] = value
    if not scores:
        raise FeedValidationError("EPSS vazio")
    if previous_count and len(scores) < previous_count * (1 - MAX_EPSS_DROP_RATIO):
        raise FeedValidationError("o EPSS perdeu demasiadas entradas: atualização recusada")
    return scores
