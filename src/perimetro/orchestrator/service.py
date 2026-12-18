"""Processo do orquestrador: retira scans da fila, planeia, guarda o plano e despacha.

Corre na zona "core" com a chave privada de assinatura, a BD (papel da aplicação, sob
RLS) e só o utilizador ``orchestrator`` do broker de scan (escreve nas filas, lê as
confirmações do egress; não lê resultados).

Para cada scan: o domínio tem de continuar verificado e o TXT é consultado outra vez
(no planeador); os nomes vêm da BD e são filtrados pelo âmbito; o plano assinado é
gravado ANTES do despacho, para que o processador o possa verificar. Qualquer falha
deixa o scan em "failed" com um motivo legível e, se o egress já foi aberto, revoga-o.

Antes do despacho correm também as verificações de DNS e email do domínio (SPF, DMARC,
DKIM, MTA-STS, DNSSEC, CAA e subdomain takeover, ADR 0034). Só consultas DNS pelo
resolver fixado; uma falha aqui fica registada e não impede o scan.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from perimetro.core import manifest as m
from perimetro.core.config import db_dsn
from perimetro.core.logs import setup_logging
from perimetro.core.netpolicy import IPNetwork, ScopePolicy
from perimetro.core.queue import ACK_PREFIX, EGRESS_QUEUE, EgressMessage, encode
from perimetro.core.verification import DnsTxtLookup, TxtLookup, VerificationChallenge
from perimetro.db.session import Conn, Database
from perimetro.dnscheck.checks import run_all
from perimetro.dnscheck.lookup import DnsLookup, Lookup
from perimetro.dnscheck.store import record
from perimetro.orchestrator.dispatch import DispatchError, dispatch
from perimetro.orchestrator.planner import PlannedJob, PlanningError, plan_job
from perimetro.orchestrator.resolution import DnsResolver, Resolver
from perimetro.orchestrator.schedules import enqueue_due
from perimetro.worker.service import connect

log = logging.getLogger("perimetro.orchestrator")

MAX_SKIPPED_IN_AUDIT = 50


class Broker(Protocol):
    def rpush(self, name: str, *values: bytes) -> object: ...

    def exists(self, *names: str) -> int: ...

    def get(self, name: str) -> Any: ...


@dataclass(frozen=True, slots=True)
class Config:
    key: m.SigningKey
    txt_lookup: TxtLookup
    resolver: Resolver
    lab_networks: tuple[IPNetwork, ...] = ()
    ack_timeout: float = 30.0
    parameters: m.ScanParameters = field(default_factory=m.ScanParameters)
    dns_lookup: Lookup | None = None  # verificações de DNS e email (ADR 0034)

    @property
    def lab_mode(self) -> bool:
        return bool(self.lab_networks)


def _fail(db: Database, org: uuid.UUID, job: uuid.UUID, reason: str) -> None:
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET status = 'failed', reason = %s, finished_at = now() "
            "WHERE id = %s AND status IN ('queued', 'running')",
            (reason[:200], job),
        )
        _audit(conn, org, "scan.falhou", job, {"motivo": reason[:200]})
    log.warning("scan falhou", extra={"job_id": str(job), "motivo": reason[:200]})


def _audit(conn: Conn, org: uuid.UUID, action: str, job: uuid.UUID, details: object) -> None:
    conn.execute(
        "INSERT INTO perimetro.audit_log (org_id, action, target, details) VALUES (%s, %s, %s, %s)",
        (org, action, str(job), json.dumps(details, ensure_ascii=False)),
    )


def _claim(db: Database) -> tuple[uuid.UUID, uuid.UUID] | None:
    with db.identity() as conn:
        row = conn.execute("SELECT job_id, org_id FROM perimetro.claim_next_scan()").fetchone()
    if row is None:
        return None
    return uuid.UUID(str(row["job_id"])), uuid.UUID(str(row["org_id"]))


def _plan(db: Database, cfg: Config, job: uuid.UUID, org: uuid.UUID) -> PlannedJob:
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT j.hostnames, d.name, d.token, d.status FROM perimetro.scan_jobs j "
            "JOIN perimetro.domains d ON d.id = j.domain_id WHERE j.id = %s",
            (job,),
        ).fetchone()
    if row is None:
        raise PlanningError("scan desapareceu")
    if row["status"] != "verified":
        raise PlanningError("o domínio deixou de estar verificado")
    hostnames = row["hostnames"]
    if not isinstance(hostnames, list):
        raise PlanningError("nomes inválidos")
    policy = ScopePolicy(
        verified_scope=str(row["name"]), lab_mode=cfg.lab_mode, lab_networks=cfg.lab_networks
    )
    planned = plan_job(
        policy=policy,
        challenge=VerificationChallenge(domain=str(row["name"]), token=str(row["token"])),
        txt_lookup=cfg.txt_lookup,
        hostnames=[str(h) for h in hostnames],
        resolver=cfg.resolver,
        key=cfg.key,
        job_id=job,
        org_id=org,
        parameters=cfg.parameters,
    )
    if planned is None:
        raise NoTargetsError("nenhum alvo autorizado (ver auditoria)")
    return planned


class NoTargetsError(PlanningError):
    """O TXT é válido, mas nenhum nome resolveu para um alvo autorizado."""


def dns_checks(db: Database, lookup: Lookup, job: uuid.UUID, org: uuid.UUID) -> None:
    """Verificações de DNS e email do domínio do scan. Nunca levanta: o scan segue."""
    try:
        with db.tenant(org) as conn:
            row = conn.execute(
                "SELECT j.hostnames, d.id, d.name FROM perimetro.scan_jobs j "
                "JOIN perimetro.domains d ON d.id = j.domain_id WHERE j.id = %s",
                (job,),
            ).fetchone()
        if row is None:
            return
        hostnames = row["hostnames"] if isinstance(row["hostnames"], list) else []
        report = run_all(str(row["name"]), [str(h) for h in hostnames], lookup)
        with db.tenant(org) as conn:
            stored = record(conn, org, job, uuid.UUID(str(row["id"])), report)
            _audit(
                conn,
                org,
                "scan.dns",
                job,
                {
                    "verificado": sorted(report.conclusive),
                    "abertos": stored.open,
                    "novos": stored.new,
                    "corrigidos": stored.fixed,
                },
            )
    except Exception as exc:  # noqa: BLE001 - as verificações de DNS não param o scan
        log.error(  # noqa: TRY400 - sem traceback: pode trazer valores do DNS
            "verificações de DNS falharam", extra={"job_id": str(job), "erro": type(exc).__name__}
        )


def run_once(db: Database, broker: Broker, cfg: Config) -> uuid.UUID | None:
    """Trata um scan da fila. Devolve o id tratado, ou None se a fila estiver vazia."""
    claimed = _claim(db)
    if claimed is None:
        return None
    job, org = claimed
    try:
        planned = _plan(db, cfg, job, org)
    except PlanningError as exc:
        # Sem alvos com IP (por exemplo, só um CNAME pendente) o domínio continua
        # verificado: o DNS ainda se analisa. Com o TXT inválido, nada corre.
        if isinstance(exc, NoTargetsError) and cfg.dns_lookup is not None:
            dns_checks(db, cfg.dns_lookup, job, org)
        _fail(db, org, job, str(exc))
        return job
    with db.tenant(org) as conn:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET manifest_token = %s WHERE id = %s",
            (planned.token, job),
        )
        _audit(
            conn,
            org,
            "scan.planeado",
            job,
            {
                "alvos": [[t.hostname, t.ip, t.state.name] for t in planned.targets],
                "excluidos": [
                    [s.hostname, s.ip, s.reason] for s in planned.skipped[:MAX_SKIPPED_IN_AUDIT]
                ],
            },
        )
    # Antes do despacho: os achados entram nas diferenças e nos alertas deste scan, que só
    # fecha depois de todos os passos dos workers.
    if cfg.dns_lookup is not None:
        dns_checks(db, cfg.dns_lookup, job, org)
    try:
        sent = dispatch(broker, planned, job, ack_timeout=cfg.ack_timeout)
    except DispatchError as exc:
        broker.rpush(EGRESS_QUEUE, encode(EgressMessage(token=planned.token, action="revoke")))
        _fail(db, org, job, str(exc))
        return job
    refused = _refused_from_ack(broker.get(f"{ACK_PREFIX}{job}"))
    if refused:
        with db.tenant(org) as conn:
            _audit(conn, org, "scan.ips_em_pausa_24h", job, {"ips": refused[:50]})
    log.info(
        "scan despachado",
        extra={"job_id": str(job), "passos": [t.value for t in sent], "em_pausa": len(refused)},
    )
    return job


def _refused_from_ack(raw: bytes | str | None) -> list[str]:
    """IPs em pausa de 24 h, lidos da confirmação do egress. A confirmação vem do broker:
    qualquer forma inesperada conta como "nenhum" (só alimenta a auditoria)."""
    try:
        ack = json.loads(raw or b"{}")
    except (ValueError, RecursionError):
        return []
    refused = ack.get("refused_cooldown") if isinstance(ack, dict) else None
    if not isinstance(refused, list):
        return []
    return [str(ip)[:45] for ip in refused if isinstance(ip, str)]


def _lab_networks() -> tuple[IPNetwork, ...]:
    if os.environ.get("PERIMETRO_ALLOW_LAB") != "1":
        return ()
    raw = os.environ.get("PERIMETRO_LAB_NETWORKS", "")
    nets = tuple(ipaddress.ip_network(n.strip()) for n in raw.split(",") if n.strip())
    if not nets:
        raise ValueError("modo lab exige PERIMETRO_LAB_NETWORKS")
    return nets


def load_signing_key(path: Path, key_id: str) -> m.SigningKey:
    raw = load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(raw, Ed25519PrivateKey):
        raise TypeError("a chave de assinatura tem de ser Ed25519")
    return m.SigningKey(key_id, raw)


RETENTION_DAYS = 90
RETENTION_EVERY = 3600.0


def apply_retention(db: Database, days: int = RETENTION_DAYS) -> dict[str, int]:
    """Apaga provas de achados não vistos há ``days`` dias e entregas de alertas
    antigas (ADR 0020). A função na BD não aceita menos de 30 dias."""
    with db.identity() as conn:
        row = conn.execute(
            "SELECT provas, entregas FROM perimetro.apply_retention(%s)", (days,)
        ).fetchone()
    counts = {k: int(str(v)) for k, v in (row or {}).items()}
    if any(counts.values()):
        log.info("retenção aplicada", extra=counts)
    return counts


def expire_decisions(db: Database) -> int:
    """Riscos aceites com o prazo passado (ADR 0045): a decisão termina como "expirou" e
    o achado volta a "aberto", com registo na auditoria. Organização a organização, sob
    RLS; a lista das organizações vem de uma função que só devolve ids."""
    with db.identity() as conn:
        rows = conn.execute("SELECT org_id FROM perimetro.orgs_with_expired_decisions()").fetchall()
    total = 0
    for org in (uuid.UUID(str(r["org_id"])) for r in rows):
        with db.tenant(org) as conn:
            ended = conn.execute(
                "UPDATE perimetro.finding_decisions SET ended_at = now(), "
                "ended_reason = 'expirou' WHERE ended_at IS NULL AND expires_at <= now() "
                "RETURNING finding_id"
            ).fetchall()
            ids = [r["finding_id"] for r in ended]
            conn.execute(
                "UPDATE perimetro.findings SET status = 'aberto' "
                "WHERE id = ANY(%s) AND status = 'risco_aceite'",
                (ids,),
            )
            for finding in ids:
                conn.execute(
                    "INSERT INTO perimetro.audit_log (org_id, action, target) "
                    "VALUES (%s, 'finding.aceitacao_expirou', %s)",
                    (org, str(finding)),
                )
            total += len(ids)
    if total:
        log.info("aceitações de risco expiradas", extra={"n": total})
    return total


def serve(
    db: Database,
    broker: Broker,
    cfg: Config,
    *,
    sleep: Callable[[float], None] = time.sleep,
    iterations: int | None = None,
) -> None:
    done = 0
    last_sweep = 0.0
    last_retention = 0.0
    while iterations is None or done < iterations:
        done += 1
        if time.monotonic() - last_retention > RETENTION_EVERY or last_retention == 0.0:
            apply_retention(db)
            last_retention = time.monotonic()
        if time.monotonic() - last_sweep > 60:
            with db.identity() as conn:
                row = conn.execute("SELECT perimetro.fail_stale_scans() AS n").fetchone()
            if row and row["n"]:
                log.warning("scans expirados sem resultados", extra={"n": row["n"]})
            enqueue_due(db)
            expire_decisions(db)
            last_sweep = time.monotonic()
        if run_once(db, broker, cfg) is None:
            sleep(2)


def main() -> None:  # pragma: no cover - processo de longa duração, testado no Compose
    setup_logging()
    broker = connect(
        os.environ["PERIMETRO_BROKER_URL"], Path(os.environ["PERIMETRO_BROKER_PASSWORD_FILE"])
    )
    resolver_ip = os.environ["PERIMETRO_RESOLVER"]
    cfg = Config(
        key=load_signing_key(
            Path(os.environ["PERIMETRO_SIGNING_KEY_FILE"]),
            os.environ.get("PERIMETRO_SIGNING_KEY_ID", "orq-1"),
        ),
        txt_lookup=DnsTxtLookup(nameservers=[resolver_ip]),
        resolver=DnsResolver([resolver_ip]),
        lab_networks=_lab_networks(),
        dns_lookup=DnsLookup([resolver_ip]),
    )
    db = Database(db_dsn(), max_size=2)
    db.open()
    log.info("orquestrador pronto", extra={"lab": cfg.lab_mode})
    serve(db, broker, cfg)


if __name__ == "__main__":  # pragma: no cover
    main()
