"""Feeds KEV e EPSS na base de dados (esquema ``perimetro_intel``, ADR 0033).

Escrita: só o serviço ``intel`` (papel ``perimetro_intel``), numa transação por feed. A
versão anterior fica em uso até a nova passar a validação completa.

Leitura: o processador usa :class:`DbIntel`, que guarda o catálogo KEV em memória e só o
volta a ler quando a versão na BD muda. O EPSS (centenas de milhares de linhas) é lido
CVE a CVE.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import date

from perimetro.db.session import Conn
from perimetro.intel.edge import KevRecord, kev_records
from perimetro.intel.feeds import KevCatalog

ConnFactory = Callable[[], AbstractContextManager[Conn]]
REFRESH_SECONDS = 60.0


@dataclass(frozen=True, slots=True)
class FeedState:
    version: str
    entries: int
    sha256: str


def feed_state(conn: Conn, feed: str) -> FeedState | None:
    row = conn.execute(
        "SELECT version, entries, sha256 FROM perimetro_intel.feeds WHERE feed = %s", (feed,)
    ).fetchone()
    if row is None:
        return None
    return FeedState(str(row["version"]), int(str(row["entries"])), str(row["sha256"]))


def _record(  # noqa: PLR0913, PLR0917
    conn: Conn, feed: str, version: str, entries: int, raw: bytes, source: str
) -> None:
    conn.execute(
        "INSERT INTO perimetro_intel.feeds (feed, version, entries, sha256, source) "
        "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (feed) DO UPDATE SET "
        "version = EXCLUDED.version, entries = EXCLUDED.entries, sha256 = EXCLUDED.sha256, "
        "source = EXCLUDED.source, fetched_at = now()",
        (feed, version, entries, hashlib.sha256(raw).hexdigest(), source[:512]),
    )


def store_kev(conn: Conn, catalog: KevCatalog, raw: bytes, source: str) -> set[str]:
    """Substitui o catálogo. Devolve as CVE que não estavam no catálogo anterior."""
    before = {str(r["cve"]) for r in conn.execute("SELECT cve FROM perimetro_intel.kev")}
    conn.execute("DELETE FROM perimetro_intel.kev")
    with conn.cursor().copy(
        "COPY perimetro_intel.kev (cve, vendor, product, date_added, ransomware) FROM STDIN"
    ) as copy:
        for v in catalog.vulnerabilities:
            copy.write_row(
                (
                    v.cveID,
                    v.vendorProject,
                    v.product,
                    v.dateAdded,
                    v.knownRansomwareCampaignUse == "Known",
                )
            )
    _record(conn, "kev", catalog.catalogVersion, catalog.count, raw, source)
    return {v.cveID for v in catalog.vulnerabilities} - before


def store_epss(
    conn: Conn, scores: dict[str, float], score_date: date, raw: bytes, source: str
) -> None:
    conn.execute("DELETE FROM perimetro_intel.epss")
    with conn.cursor().copy(
        "COPY perimetro_intel.epss (cve, score, score_date) FROM STDIN"
    ) as copy:
        for cve, score in scores.items():
            copy.write_row((cve, round(score, 5), score_date))
    _record(conn, "epss", score_date.isoformat(), len(scores), raw, source)


def load_kev(conn: Conn) -> tuple[str | None, tuple[KevRecord, ...]]:
    state = feed_state(conn, "kev")
    rows = conn.execute(
        "SELECT cve, vendor, product, date_added, ransomware FROM perimetro_intel.kev"
    ).fetchall()
    return (state.version if state else None), kev_records(rows)


@dataclass(frozen=True, slots=True)
class CveIntel:
    in_kev: bool = False
    kev_date_added: str | None = None
    kev_ransomware: bool = False
    kev_version: str | None = None
    epss: float | None = None
    epss_date: date | None = None


def cve_intel(conn: Conn, cve: str, kev_version: str | None) -> CveIntel:
    kev = conn.execute(
        "SELECT date_added, ransomware FROM perimetro_intel.kev WHERE cve = %s", (cve,)
    ).fetchone()
    epss = conn.execute(
        "SELECT score, score_date FROM perimetro_intel.epss WHERE cve = %s", (cve,)
    ).fetchone()
    added = kev["date_added"] if kev else None
    scored = epss["score_date"] if epss else None
    return CveIntel(
        in_kev=kev is not None,
        kev_date_added=added.isoformat() if isinstance(added, date) else None,
        kev_ransomware=bool(kev["ransomware"]) if kev else False,
        kev_version=kev_version if kev is not None else None,
        epss=float(str(epss["score"])) if epss else None,
        epss_date=scored if isinstance(scored, date) else None,
    )


class DbIntel:
    """Fonte de threat intelligence do processador, lida da BD."""

    def __init__(self, connect: ConnFactory, clock: Callable[[], float] = time.monotonic) -> None:
        self._connect = connect
        self._clock = clock
        self._lock = threading.Lock()
        self._version: str | None = None
        self._kev: tuple[KevRecord, ...] = ()
        self._checked: float | None = None

    def _refresh(self, conn: Conn) -> None:
        now = self._clock()
        if self._checked is not None and now - self._checked < REFRESH_SECONDS:
            return
        state = feed_state(conn, "kev")
        version = state.version if state else None
        if version != self._version or self._checked is None:
            self._version, self._kev = load_kev(conn)
        self._checked = now

    def kev_snapshot(self) -> tuple[str | None, tuple[KevRecord, ...]]:
        with self._lock, self._connect() as conn:
            self._refresh(conn)
            return self._version, self._kev

    def lookup(self, cve: str) -> CveIntel | None:
        with self._lock, self._connect() as conn:
            self._refresh(conn)
            return cve_intel(conn, cve, self._version)
