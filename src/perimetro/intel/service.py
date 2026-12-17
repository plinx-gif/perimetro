"""Serviço de threat intelligence: KEV e EPSS na BD e reavaliação diária (ADR 0033).

Uso:
    python -m perimetro.intel.service                 ciclo contínuo (contentor "intel")
    python -m perimetro.intel.service uma-vez         descarrega, guarda e reavalia uma vez
    python -m perimetro.intel.service importar-kev F  importa um ficheiro KEV (sem rede)
    python -m perimetro.intel.service importar-epss F importa um CSV do EPSS (.csv ou .gz)
    python -m perimetro.intel.service reavaliar       só reavalia, com o que está na BD

A importação de ficheiros serve instalações sem saída para a Internet: o operador
descarrega os feeds noutra máquina e copia-os. Passam pelas mesmas validações. Com
``PERIMETRO_INTEL_OFFLINE=1`` o ciclo contínuo não descarrega nada e só reavalia (é
assim no laboratório, para os resultados não dependerem da Internet).

Corre com o papel ``perimetro_intel`` (o único que escreve os feeds), na rede core e numa
rede de saída só sua ("feeds"). Não tem a KEK, nem o broker, nem acesso aos workers.
"""

from __future__ import annotations

import logging
import os
import ssl
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from perimetro.core.config import db_dsn
from perimetro.core.errors import FeedValidationError
from perimetro.core.logs import setup_logging
from perimetro.db.session import Database
from perimetro.intel.feeds import (
    epss_score_date,
    gunzip_limited,
    parse_epss_csv,
    parse_kev,
)
from perimetro.intel.fetch import fetch
from perimetro.intel.reevaluate import Outcome, reevaluate_org
from perimetro.intel.store import feed_state, load_kev, store_epss, store_kev

log = logging.getLogger("perimetro.intel")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
Fetcher = Callable[[str], bytes]


def import_kev(db: Database, raw: bytes, source: str) -> int:
    """Valida e guarda o KEV. Devolve quantas CVE são novas face à versão anterior."""
    with db.identity() as conn:
        previous = feed_state(conn, "kev")
        catalog = parse_kev(raw, previous.entries if previous else None)
        if previous is not None and previous.version > catalog.catalogVersion:
            raise FeedValidationError("versão do KEV mais antiga do que a guardada")
        new = store_kev(conn, catalog, raw, source)
    log.info("KEV guardado", extra={"versao": catalog.catalogVersion, "novas": len(new)})
    return len(new)


def import_epss(db: Database, raw: bytes, source: str) -> int:
    if raw[:2] == b"\x1f\x8b":
        raw = gunzip_limited(raw)
    score_date = epss_score_date(raw)
    with db.identity() as conn:
        previous = feed_state(conn, "epss")
        scores = parse_epss_csv(raw, previous.entries if previous else None)
        if previous is not None and previous.version > score_date.isoformat():
            raise FeedValidationError("EPSS mais antigo do que o guardado")
        store_epss(conn, scores, score_date, raw, source)
    log.info("EPSS guardado", extra={"data": score_date.isoformat(), "entradas": len(scores)})
    return len(scores)


def reevaluate_all(db: Database) -> Outcome:
    with db.identity() as conn:
        version, kev = load_kev(conn)
        orgs = [
            uuid.UUID(str(r["org_id"]))
            for r in conn.execute("SELECT org_id FROM perimetro.intel_orgs()").fetchall()
        ]
    today = datetime.now(UTC).date()
    total = Outcome()
    for org in orgs:
        with db.tenant(org) as conn:
            out = reevaluate_org(conn, org, version, kev, today)
        total = Outcome(
            total.updated + out.updated,
            total.created + out.created,
            total.events + out.events,
            total.alerts + out.alerts,
        )
    log.info(
        "reavaliação concluída",
        extra={
            "organizacoes": len(orgs),
            "atualizados": total.updated,
            "criados": total.created,
            "novos_p1": total.events,
            "alertas": total.alerts,
        },
    )
    return total


@dataclass(frozen=True, slots=True)
class Sources:
    kev_url: str = KEV_URL
    epss_url: str = EPSS_URL


def run_once(db: Database, get: Fetcher, sources: Sources) -> Outcome:
    """Cada feed falha sozinho: um EPSS em baixo não impede o KEV (nem o contrário), e
    a versão anterior fica em uso. A reavaliação corre sempre."""
    for name, url, store in (
        ("kev", sources.kev_url, import_kev),
        ("epss", sources.epss_url, import_epss),
    ):
        try:
            store(db, get(url), url)
        except FeedValidationError as exc:
            log.warning("feed não atualizado", extra={"feed": name, "motivo": str(exc)[:200]})
    return reevaluate_all(db)


def _db() -> Database:
    db = Database(db_dsn(), max_size=2)
    db.open()  # recusa arrancar se o papel ou o esquema violarem a ADR 0005
    return db


def main(argv: list[str]) -> int:  # pragma: no cover - testado no Compose
    setup_logging()
    logging.getLogger("httpx").setLevel(logging.WARNING)
    if len(argv) == 2 and argv[0] in ("importar-kev", "importar-epss"):
        db = _db()
        raw = Path(argv[1]).read_bytes()
        source = f"ficheiro:{Path(argv[1]).name}"
        (import_kev if argv[0] == "importar-kev" else import_epss)(db, raw, source)
        reevaluate_all(db)
        return 0
    if argv == ["reavaliar"]:
        reevaluate_all(_db())
        return 0
    if argv not in ([], ["uma-vez"]):
        print(__doc__, file=sys.stderr)
        return 2
    sources = Sources(
        kev_url=os.environ.get("PERIMETRO_INTEL_KEV_URL", KEV_URL),
        epss_url=os.environ.get("PERIMETRO_INTEL_EPSS_URL", EPSS_URL),
    )
    tls = ssl.create_default_context()

    def get(url: str) -> bytes:
        return fetch(url, tls=tls)

    db = _db()
    interval = float(os.environ.get("PERIMETRO_INTEL_INTERVAL_HOURS", "6")) * 3600
    offline = os.environ.get("PERIMETRO_INTEL_OFFLINE") == "1"
    log.info(
        "serviço intel pronto", extra={"intervalo_horas": interval / 3600, "sem_rede": offline}
    )
    while True:
        if offline:
            reevaluate_all(db)
        else:
            run_once(db, get, sources)
        if argv == ["uma-vez"]:
            return 0
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
