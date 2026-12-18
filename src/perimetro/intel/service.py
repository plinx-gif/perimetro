"""Serviço de threat intelligence: KEV e EPSS na BD e reavaliação diária (ADR 0033).

Uso:
    python -m perimetro.intel.service                 ciclo contínuo (contentor "intel")
    python -m perimetro.intel.service uma-vez         descarrega, guarda e reavalia uma vez
    python -m perimetro.intel.service importar-kev F  importa um ficheiro KEV (sem rede)
    python -m perimetro.intel.service importar-epss F importa um CSV do EPSS (.csv ou .gz)
    python -m perimetro.intel.service reavaliar       só reavalia, com o que está na BD
    python -m perimetro.intel.service fugas           consulta o HIBP uma vez (ADR 0040)
    python -m perimetro.intel.service expiracao       consulta o RDAP uma vez (ADR 0047)

A importação de ficheiros serve instalações sem saída para a Internet: o operador
descarrega os feeds noutra máquina e copia-os. Passam pelas mesmas validações. Com
``PERIMETRO_INTEL_OFFLINE=1`` o ciclo contínuo não descarrega nada e só reavalia (é
assim no laboratório, para os resultados não dependerem da Internet).

Uma vez por dia (fora do modo sem rede) consulta por RDAP a data de expiração do registo
de cada domínio verificado.

Com ``PERIMETRO_HIBP_KEY_FILE`` (chave da API do Have I Been Pwned), consulta também,
uma vez por dia, as contas dos domínios verificados que aparecem em fugas de dados.

Corre com o papel ``perimetro_intel`` (o único que escreve os feeds), na rede core e numa
rede de saída só sua ("feeds"). Não tem a KEK, nem o broker, nem acesso aos workers.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import ssl
import sys
import time
import urllib.parse
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from perimetro.core.config import db_dsn
from perimetro.core.errors import FeedValidationError
from perimetro.core.logs import setup_logging
from perimetro.core.netpolicy import IPNetwork
from perimetro.db.session import Conn, Database
from perimetro.intel import hibp, rdap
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


_LEAK_UPSERT = """
INSERT INTO perimetro.findings AS f (org_id, domain_id, dedup_key, rule, confidence, tier,
    score, rationale, source_tool)
VALUES (%(org)s, %(domain)s, %(dedup)s, %(rule)s, 'detetado', %(tier)s, %(score)s,
    %(why)s, 'hibp')
ON CONFLICT (org_id, dedup_key) DO UPDATE SET
    last_seen = now(), tier = EXCLUDED.tier, score = EXCLUDED.score,
    rationale = EXCLUDED.rationale
RETURNING (xmax = 0) AS created
"""


def store_leak(
    conn: Conn, org: uuid.UUID, domain_id: uuid.UUID, name: str, leak: hibp.Leak
) -> bool:
    """Um achado por domínio, atualizado a cada consulta. Devolve True se é novo."""
    row = conn.execute(
        _LEAK_UPSERT,
        {
            "org": org,
            "domain": domain_id,
            "dedup": hibp.dedup_key(org, domain_id),
            "rule": hibp.RULE,
            "tier": leak.tier,
            "score": hibp.SCORE[leak.tier],
            "why": json.dumps(hibp.rationale(name, leak), ensure_ascii=False),
        },
    ).fetchone()
    return bool(row and row["created"])


def check_leaks(
    db: Database,
    get_domain: Fetcher,
    catalog_raw: bytes,
    today: date,
    pause: float = 0.0,
) -> int:
    """Pergunta ao HIBP por cada domínio verificado. Um domínio que falha (por exemplo,
    não verificado na conta HIBP do operador) não impede os outros. Devolve quantos
    domínios têm contas em fugas."""
    catalog = hibp.parse_breaches(catalog_raw)
    with db.identity() as conn:
        domains = conn.execute("SELECT org_id, domain_id, name FROM perimetro.hibp_domains()")
        rows = domains.fetchall()
    found = 0
    for i, r in enumerate(rows):
        if i and pause:
            time.sleep(pause)  # limite de pedidos da chave do HIBP
        name = str(r["name"])
        try:
            leak = hibp.assess(hibp.parse_domain(get_domain(name)), catalog, today)
        except FeedValidationError as exc:
            log.warning("HIBP sem resposta útil", extra={"dominio": name, "motivo": str(exc)[:200]})
            continue
        if leak is None:
            continue
        org = uuid.UUID(str(r["org_id"]))
        with db.tenant(org) as conn:
            created = store_leak(conn, org, uuid.UUID(str(r["domain_id"])), name, leak)
            conn.execute(
                "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
                "VALUES (%s, 'intel.fugas', %s, %s)",
                (
                    org,
                    name,
                    json.dumps({"contas": leak.accounts, "prioridade": leak.tier, "novo": created}),
                ),
            )
        found += 1
    log.info("consulta ao HIBP concluída", extra={"dominios": len(rows), "com_fugas": found})
    return found


_EXPIRY_UPSERT = """
INSERT INTO perimetro.findings AS f (org_id, domain_id, dedup_key, rule, confidence, tier,
    score, rationale, source_tool)
VALUES (%(org)s, %(domain)s, %(dedup)s, %(rule)s, 'validado', %(tier)s, %(score)s,
    %(why)s, 'rdap')
ON CONFLICT (org_id, dedup_key) DO UPDATE SET
    last_seen = now(), tier = EXCLUDED.tier, score = EXCLUDED.score,
    rationale = EXCLUDED.rationale
RETURNING (xmax = 0) AS created
"""

# Fecha ou reabre só o achado de expiração (migração 0020); o intel não tem UPDATE
# (status) em findings e nunca toca em risco aceite ou falso positivo.
_EXPIRY_STATUS = "SELECT perimetro.set_domain_expiry_status(%s, %s)"


def check_expiry(db: Database, get: Fetcher, bootstrap_raw: bytes, now: datetime) -> int:
    """Data de expiração de cada domínio verificado, por RDAP (ADR 0047). Um domínio sem
    RDAP no TLD, ou que falha, não impede os outros. Devolve quantos estão a expirar."""
    bootstrap = rdap.parse_bootstrap(bootstrap_raw)
    with db.identity() as conn:
        rows = conn.execute(
            "SELECT org_id, domain_id, name FROM perimetro.hibp_domains()"
        ).fetchall()
    expiring = 0
    for r in rows:
        name = str(r["name"])
        base = rdap.server_for(name, bootstrap)
        if base is None:
            log.info("TLD sem RDAP no bootstrap da IANA", extra={"dominio": name})
            continue
        try:
            raw = get(rdap.domain_url(base, name))
            expires = rdap.parse_expiry(raw) if raw else None
        except FeedValidationError as exc:
            log.warning("RDAP sem resposta útil", extra={"dominio": name, "motivo": str(exc)[:200]})
            continue
        if expires is None:
            continue
        found = rdap.assess(expires, now)
        org, domain_id = uuid.UUID(str(r["org_id"])), uuid.UUID(str(r["domain_id"]))
        dedup = rdap.dedup_key(org, domain_id)
        with db.tenant(org) as conn:
            if found.tier is None:
                conn.execute(_EXPIRY_STATUS, (dedup, True))
                continue
            row = conn.execute(
                _EXPIRY_UPSERT,
                {
                    "org": org,
                    "domain": domain_id,
                    "dedup": dedup,
                    "rule": rdap.RULE,
                    "tier": found.tier,
                    "score": rdap.SCORE[found.tier],
                    "why": json.dumps(rdap.rationale(name, found, now), ensure_ascii=False),
                },
            ).fetchone()
            conn.execute(_EXPIRY_STATUS, (dedup, False))  # renovado e outra vez perto: reabre
            conn.execute(
                "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
                "VALUES (%s, 'intel.dominio_a_expirar', %s, %s)",
                (
                    org,
                    name,
                    json.dumps(
                        {
                            "expira": found.expires.isoformat(),
                            "prioridade": found.tier,
                            "novo": bool(row and row["created"]),
                        }
                    ),
                ),
            )
        expiring += 1
    log.info("consulta RDAP concluída", extra={"dominios": len(rows), "a_expirar": expiring})
    return expiring


def hibp_domain_url(name: str, api: str = hibp.API) -> str:
    return f"{api}/breacheddomain/{urllib.parse.quote(name, safe='.-')}"


@dataclass(frozen=True, slots=True)
class HibpEndpoint:
    """Onde está a API do HIBP. Fora do laboratório é sempre a oficial; com
    PERIMETRO_ALLOW_LAB=1 pode ser o simulador do laboratório (lab/hibp_mock.py), num IP
    privado autorizado e com a CA de teste (ADR 0040)."""

    api: str = hibp.API
    lab_networks: tuple[IPNetwork, ...] = ()


def hibp_endpoint(env: Mapping[str, str], tls: ssl.SSLContext) -> HibpEndpoint:
    if env.get("PERIMETRO_ALLOW_LAB") != "1" or not env.get("PERIMETRO_LAB_HIBP_API"):
        return HibpEndpoint()
    ca = env.get("PERIMETRO_LAB_CA_FILE")
    if ca:
        tls.load_verify_locations(ca)
    networks = tuple(
        ipaddress.ip_network(n.strip())
        for n in env.get("PERIMETRO_LAB_HIBP_NETWORKS", "").split(",")
        if n.strip()
    )
    return HibpEndpoint(api=env["PERIMETRO_LAB_HIBP_API"].rstrip("/"), lab_networks=networks)


def _db() -> Database:
    db = Database(db_dsn(), max_size=2)
    db.open()  # recusa arrancar se o papel ou o esquema violarem a ADR 0005
    return db


def main(argv: list[str]) -> int:  # noqa: PLR0911, PLR0915  # pragma: no cover - testado no Compose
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
    if argv not in ([], ["uma-vez"], ["fugas"], ["expiracao"]):
        print(__doc__, file=sys.stderr)
        return 2
    sources = Sources(
        kev_url=os.environ.get("PERIMETRO_INTEL_KEV_URL", KEV_URL),
        epss_url=os.environ.get("PERIMETRO_INTEL_EPSS_URL", EPSS_URL),
    )
    tls = ssl.create_default_context()

    def get(url: str) -> bytes:
        return fetch(url, tls=tls)

    hibp_tls = ssl.create_default_context()
    endpoint = hibp_endpoint(os.environ, hibp_tls)
    key_file = os.environ.get("PERIMETRO_HIBP_KEY_FILE")
    key = Path(key_file).read_text().strip() if key_file else ""
    pause = float(os.environ.get("PERIMETRO_HIBP_PAUSE_SECONDS", "6.5"))

    def leaks(db: Database) -> None:
        def domain(name: str) -> bytes:
            return fetch(
                hibp_domain_url(name, endpoint.api),
                tls=hibp_tls,
                headers={"hibp-api-key": key},
                limit=hibp.MAX_DOMAIN_BYTES,
                missing_ok=True,
                lab_networks=endpoint.lab_networks,
            )

        try:
            catalog = fetch(
                f"{endpoint.api}/breaches",
                tls=hibp_tls,
                limit=hibp.MAX_BREACHES_BYTES,
                lab_networks=endpoint.lab_networks,
            )
            check_leaks(db, domain, catalog, datetime.now(UTC).date(), pause)
        except FeedValidationError as exc:
            log.warning("HIBP indisponível", extra={"motivo": str(exc)[:200]})

    def expiry(db: Database) -> None:
        def domain(url: str) -> bytes:
            return fetch(url, tls=tls, limit=rdap.MAX_DOMAIN_BYTES, missing_ok=True)

        try:
            boot = fetch(rdap.BOOTSTRAP_URL, tls=tls, limit=rdap.MAX_BOOTSTRAP_BYTES)
            check_expiry(db, domain, boot, datetime.now(UTC))
        except FeedValidationError as exc:
            log.warning("bootstrap RDAP indisponível", extra={"motivo": str(exc)[:200]})

    db = _db()
    if argv == ["expiracao"]:
        expiry(db)
        return 0
    if argv == ["fugas"]:
        if not key:
            print("falta PERIMETRO_HIBP_KEY_FILE", file=sys.stderr)
            return 2
        leaks(db)
        return 0
    interval = float(os.environ.get("PERIMETRO_INTEL_INTERVAL_HOURS", "6")) * 3600
    offline = os.environ.get("PERIMETRO_INTEL_OFFLINE") == "1"
    log.info(
        "serviço intel pronto", extra={"intervalo_horas": interval / 3600, "sem_rede": offline}
    )
    next_daily = 0.0
    while True:
        if offline:
            reevaluate_all(db)
        else:
            run_once(db, get, sources)
            if time.monotonic() >= next_daily:
                expiry(db)
                if key:
                    leaks(db)
                next_daily = time.monotonic() + 24 * 3600
        if argv == ["uma-vez"]:
            return 0
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
