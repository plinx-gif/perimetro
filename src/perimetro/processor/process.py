"""Processador de resultados: do relatório do worker para a BD, com prioridade.

O worker é tratado como não confiável (pode estar comprometido). Regras:

1. A organização vem da BD (``perimetro.scan_job_org``), nunca da mensagem. Se o
   ``org_id`` do worker não coincidir, o relatório é rejeitado e auditado.
2. O plano assinado guardado em ``scan_jobs.manifest_token`` é verificado outra vez
   (assinatura, job e organização). Cada resultado tem de corresponder a um alvo do
   plano com aquela ferramenta; um alvo inventado rejeita o relatório inteiro.
3. Um passo só é processado uma vez (``scan_steps`` UNIQUE). Um relatório rejeitado
   NÃO ocupa o passo: um atacante não consegue bloquear o resultado verdadeiro.
4. Código de saída diferente de 0 conta como falha; saída que os parsers recusem
   rejeita o passo sem gravar nada dele.
5. Provas dos achados cifradas com a chave do tenant (ADR 0008); valores extraídos já
   vêm truncados do parser.
6. Produto de borda identificado pelo nmap ou pelo httpx e presente no KEV dá um achado
   ``produto_borda_kev`` com confiança ``potencial`` (ADR 0033).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

import psycopg

from perimetro.core import manifest as m
from perimetro.core.crypto import Kek
from perimetro.core.errors import ManifestError, ScanOutputError
from perimetro.core.queue import OutcomeMessage, ResultMessage
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Conn, Database
from perimetro.intel import edge, eol
from perimetro.intel.edge import KevRecord
from perimetro.intel.scoring import (
    TIER_DEADLINE_DAYS,
    Confidence,
    FindingInput,
    NonCveRule,
    Priority,
    exposure_for_port,
    prioritize,
)
from perimetro.intel.store import CveIntel
from perimetro.scanners import exposed, protection
from perimetro.scanners import secrets as js_secrets
from perimetro.scanners.jsonl_parsers import (
    ExposedSecret,
    ExposedSourceMap,
    NucleiMatch,
    parse_httpx,
    parse_jsscan,
    parse_nuclei,
)
from perimetro.scanners.nmap_parser import parse_nmap_xml
from perimetro.scanners.web_checks import WebIssue, evaluate

log = logging.getLogger("perimetro.processor")

SENSITIVE_TAGS = frozenset({"config", "git", "env", "backup", "logs", "dump", "keys"})


__all__ = ["CveIntel", "Intel", "NoIntel", "Processed", "process_result"]


class Intel(Protocol):
    def lookup(self, cve: str) -> CveIntel | None: ...

    def kev_snapshot(self) -> tuple[str | None, tuple[KevRecord, ...]]: ...


class NoIntel:
    """Sem feeds carregados: a prioridade usa só CVSS e regras."""

    def lookup(self, cve: str) -> CveIntel | None:
        return None

    def kev_snapshot(self) -> tuple[str | None, tuple[KevRecord, ...]]:
        return None, ()


@dataclass(frozen=True, slots=True)
class Processed:
    status: str  # ok | falhou | rejeitado
    reason: str
    services: int = 0
    findings: int = 0


class _RejectedError(Exception):
    """Relatório rejeitado: nada dele é gravado, exceto o registo de auditoria."""


def _returned_id(row: dict[str, object] | None) -> uuid.UUID:
    if row is None:
        raise RuntimeError("INSERT ... RETURNING sem linha")
    return uuid.UUID(str(row["id"]))


class _NoNonces:
    def claim(self, nonce: str, ttl_seconds: int) -> bool:  # pragma: no cover - consume=False
        return True


def _job_org(db: Database, job: uuid.UUID) -> uuid.UUID | None:
    with db.identity() as conn:
        row = conn.execute("SELECT perimetro.scan_job_org(%s) AS org", (job,)).fetchone()
    org = row["org"] if row else None
    return org if isinstance(org, uuid.UUID) else None


def _audit(
    db: Database, org: uuid.UUID, action: str, target: str, details: dict[str, object]
) -> None:
    with db.tenant(org) as conn:
        conn.execute(
            "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
            "VALUES (%s, %s, %s, %s)",
            (org, action, target[:512], json.dumps(details)),
        )


def _plan_targets(
    message: ResultMessage, manifest: m.Manifest
) -> list[tuple[OutcomeMessage, m.Target]]:
    by_key = {(t.hostname, t.ip): t for t in manifest.targets if message.tool in t.tools}
    pairs: list[tuple[OutcomeMessage, m.Target]] = []
    seen: set[tuple[str, str]] = set()
    for outcome in message.outcomes:
        key = (outcome.hostname, outcome.ip)
        target = by_key.get(key)
        if target is None:
            raise _RejectedError("resultado para um alvo ou ferramenta fora do plano")
        if key in seen:
            raise _RejectedError("alvo repetido no relatório")
        seen.add(key)
        pairs.append((outcome, target))
    return pairs


def _step_reason(
    pairs: list[tuple[OutcomeMessage, m.Target]], failures: list[OutcomeMessage]
) -> str:
    if failures:
        return f"código de saída {failures[0].returncode} em {failures[0].hostname}"
    skipped = [o for o, _ in pairs if not o.ran and o.reason]
    if skipped and not any(o.ran for o, _ in pairs):
        # Nenhum alvo tocado (ex.: DNS rebinding apanhado pelo worker): o passo não
        # falhou, mas o motivo tem de ficar visível no scan.
        return f"nenhum alvo analisado: {skipped[0].reason} ({skipped[0].hostname})"
    return ""


def _stdout(outcome: OutcomeMessage) -> bytes:
    if outcome.stdout_b64 is None:
        return b""
    try:
        return base64.b64decode(outcome.stdout_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ScanOutputError("stdout não está em base64") from exc


_exposure = exposure_for_port


def _rule(match: NucleiMatch) -> NonCveRule:
    if "exposure" in match.tags and SENSITIVE_TAGS & set(match.tags):
        return NonCveRule.SENSITIVE_FILE
    if match.severity in ("high", "critical"):
        return NonCveRule.INSECURE_CONFIG
    return NonCveRule.HARDENING


_SERVICE_INSERT = (
    "INSERT INTO perimetro.services "
    "(org_id, asset_id, port, protocol, service, product, version, cpes) "
    "VALUES (%s, %s, %s, 'tcp', %s, %s, %s, %s) "
    "ON CONFLICT (org_id, asset_id, port, protocol) DO UPDATE SET last_seen = now(), "
)
_SERVICE_UPSERT = _SERVICE_INSERT + (
    "service = COALESCE(NULLIF(EXCLUDED.service, ''), services.service), "
    "product = COALESCE(NULLIF(EXCLUDED.product, ''), services.product), "
    "version = COALESCE(NULLIF(EXCLUDED.version, ''), services.version), "
    "cpes = CASE WHEN cardinality(EXCLUDED.cpes) > 0 THEN EXCLUDED.cpes "
    "ELSE services.cpes END RETURNING id"
)
_SERVICE_FILL = _SERVICE_INSERT + (
    "service = COALESCE(NULLIF(EXCLUDED.service, ''), services.service), "
    "product = COALESCE(NULLIF(services.product, ''), EXCLUDED.product), "
    "version = COALESCE(NULLIF(services.version, ''), EXCLUDED.version) RETURNING id"
)


class _Writer:
    def __init__(
        self, conn: Conn, org: uuid.UUID, job: uuid.UUID, domain_id: uuid.UUID, intel: Intel
    ) -> None:
        self.conn, self.org, self.job, self.domain_id, self.intel = conn, org, job, domain_id, intel
        self.services = 0
        self.findings: list[tuple[uuid.UUID, bytes]] = []
        self._kev: tuple[str | None, tuple[KevRecord, ...]] | None = None
        self.today = datetime.now(UTC).date()
        # Respostas do httpx de todos os alvos do passo: a origem exposta compara-as.
        self.web_seen: list[tuple[m.Target, uuid.UUID, protection.Seen]] = []

    def kev(self) -> tuple[str | None, tuple[KevRecord, ...]]:
        if self._kev is None:
            self._kev = self.intel.kev_snapshot()
        return self._kev

    def asset(self, target: m.Target) -> uuid.UUID:
        row = self.conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (org_id, hostname, ip) DO UPDATE "
            "SET last_seen = now(), auth_state = EXCLUDED.auth_state RETURNING id",
            (self.org, self.domain_id, target.hostname, target.ip, int(target.state)),
        ).fetchone()
        return _returned_id(row)

    def service(  # noqa: PLR0913
        self,
        asset: uuid.UUID,
        port: int,
        *,
        service: str = "",
        product: str = "",
        version: str = "",
        cpes: tuple[str, ...] = (),
        authoritative: bool = True,
    ) -> uuid.UUID:
        """``authoritative``: o nmap (-sV) é a fonte de produto/versão; o httpx só
        preenche o que estiver vazio. Campos vazios nunca apagam o que já existe."""
        sql = _SERVICE_UPSERT if authoritative else _SERVICE_FILL
        row = self.conn.execute(
            sql, (self.org, asset, port, service, product, version, list(cpes))
        ).fetchone()
        self.services += 1
        return _returned_id(row)

    def finding(self, target: m.Target, asset: uuid.UUID, match: NucleiMatch) -> None:
        service_id = self.service(asset, match.port)
        cve = match.cves[0] if match.cves else None
        intel = (self.intel.lookup(cve) if cve else None) or CveIntel()
        rule = None if cve else _rule(match)
        priority = prioritize(
            FindingInput(
                cve=cve,
                exposure=_exposure(match.port),
                confidence=Confidence.VALIDATED,
                in_kev=intel.in_kev,
                kev_date_added=intel.kev_date_added,
                kev_ransomware=intel.kev_ransomware,
                epss=intel.epss,
                cvss=match.cvss_score,
                cvss_version="3.1" if match.cvss_score is not None else None,
                non_cve_rule=rule,
            )
        )
        key = (self.org, target.hostname, target.ip, match.port, match.template_id, cve or "")
        evidence = {
            "template": match.template_id,
            "nome": match.name,
            "gravidade": match.severity,
            "url": match.matched_at,
            "tags": list(match.tags),
            "extraido": list(match.extracted),
        }
        self._store(
            service_id, key, cve, match.template_id, priority, intel, match.cvss_score, evidence
        )

    def edge_product(
        self,
        target: m.Target,
        service_id: uuid.UUID,
        port: int,
        text: str,
        source_tool: str,
    ) -> None:
        """Produto de borda com entradas no KEV (ADR 0033). Sem provas: o produto e a
        versão já estão no serviço e as CVE vão na justificação."""
        version, kev = self.kev()
        found = edge.match(text, kev)
        if found is None or version is None:
            return
        priority = edge.prioritize_edge(found, self.today)
        dedup = edge.dedup_key(self.org, target.hostname, target.ip, port, found.product.key)
        self._upsert(
            service_id,
            dedup,
            None,
            edge.RULE,
            priority,
            CveIntel(kev_version=version),
            None,
            source_tool,
            Confidence.POTENTIAL,
        )

    def eol_products(
        self, target: m.Target, service_id: uuid.UUID, port: int, text: str, source_tool: str
    ) -> None:
        """Software em fim de vida pela versão que o serviço anuncia (ADR 0047)."""
        for found in eol.find(text, self.today):
            tier = eol.tier(found, self.today)
            priority = Priority(
                tier=tier,
                score=eol.SCORE[tier],
                deadline_days=TIER_DEADLINE_DAYS[tier],
                needs_confirmation=True,
                rationale=tuple(eol.rationale(found)),
            )
            dedup = eol.dedup_key(self.org, target.hostname, target.ip, port, found.product.key)
            self._upsert(
                service_id,
                dedup,
                None,
                eol.RULE,
                priority,
                CveIntel(),
                None,
                source_tool,
                Confidence.POTENTIAL,
            )

    def exposed_service(
        self, target: m.Target, service_id: uuid.UUID, port: int, service: str, product: str
    ) -> None:
        """Serviço não-HTTP que não devia estar aberto à Internet (ADR 0049)."""
        found = exposed.classify(port, service, product)
        if found is None:
            return
        tier = found.service.tier
        priority = Priority(
            tier=tier,
            score=exposed.SCORE[tier] if found.identified else exposed.SCORE[tier] - 10,
            deadline_days=TIER_DEADLINE_DAYS[tier],
            needs_confirmation=not found.identified,
            rationale=tuple(exposed.rationale(found, port, product)),
        )
        dedup = exposed.dedup_key(self.org, target.hostname, target.ip, port, found.service.key)
        self._upsert(
            service_id,
            dedup,
            None,
            found.service.rule,
            priority,
            CveIntel(),
            None,
            "nmap",
            Confidence.DETECTED if found.identified else Confidence.POTENTIAL,
        )

    def js_exposure(
        self, target: m.Target, asset: uuid.UUID, item: ExposedSecret | ExposedSourceMap
    ) -> None:
        """Segredo ou source map servidos pelo próprio site (ADR 0035). As provas são só
        o caminho e a amostra mascarada: o valor do segredo nunca chega aqui."""
        service_id = self.service(asset, item.port, authoritative=False)
        if isinstance(item, ExposedSecret):
            rule = f"segredo-{item.rule}"
            tier, why = js_secrets.secret_priority(item.rule, item.path, item.sample)
            ident = item.fingerprint
            evidence: dict[str, object] = {
                "verificacao": rule,
                "caminho": item.path,
                "amostra": item.sample,
                "impressao": item.fingerprint,
            }
        else:
            rule = "source-map-exposto"
            tier, why = js_secrets.sourcemap_priority(item.path, item.sources, item.has_code)
            ident = item.path
            evidence = {
                "verificacao": rule,
                "caminho": item.path,
                "ficheiros": item.sources,
                "codigo_fonte": item.has_code,
            }
        priority = Priority(
            tier, js_secrets.SCORE[tier], js_secrets.DEADLINE[tier], tier == "P1", why
        )
        key = (self.org, target.hostname, target.ip, item.port, rule, ident, "jsscan")
        self._store(service_id, key, None, rule, priority, CveIntel(), None, evidence, "jsscan")

    def exposed_origins(self) -> None:
        """Origem acessível sem o CDN/WAF do mesmo site (ADR 0036)."""
        where = {(s.hostname, s.obs.ip, s.obs.port): (t, a) for t, a, s in self.web_seen}
        for found in protection.exposed_origins(s for _, _, s in self.web_seen):
            origin = found.origin
            target, asset = where[(origin.hostname, origin.obs.ip, origin.obs.port)]
            service_id = self.service(asset, origin.obs.port, authoritative=False)
            priority = Priority(
                protection.TIER,
                protection.SCORE,
                protection.DEADLINE_DAYS,
                True,  # pede confirmação
                protection.rationale(found),
            )
            key = (self.org, target.hostname, target.ip, origin.obs.port, protection.RULE, "httpx")
            dedup = hashlib.sha256("|".join(map(str, key)).encode()).hexdigest()
            self._upsert(
                service_id,
                dedup,
                None,
                protection.RULE,
                priority,
                CveIntel(),
                None,
                "httpx",
                Confidence.POTENTIAL,
            )

    def web_issue(self, target: m.Target, asset: uuid.UUID, port: int, issue: WebIssue) -> None:
        """Achado de TLS ou cabeçalhos HTTP, produzido pelo httpx."""
        service_id = self.service(asset, port)
        priority = prioritize(
            FindingInput(
                cve=None,
                exposure=_exposure(port),
                confidence=Confidence.VALIDATED,
                non_cve_rule=issue.rule_class,
            )
        )
        # "httpx" na chave: nunca colide com um template do nuclei com o mesmo nome.
        key = (self.org, target.hostname, target.ip, port, issue.rule, "", "httpx")
        evidence = {"verificacao": issue.rule, "nome": issue.name, "detalhe": issue.detail}
        self._store(
            service_id, key, None, issue.rule, priority, CveIntel(), None, evidence, "httpx"
        )

    def _store(  # noqa: PLR0913, PLR0917
        self,
        service_id: uuid.UUID,
        key: tuple[object, ...],
        cve: str | None,
        rule: str,
        priority: Priority,
        intel: CveIntel,
        cvss: float | None,
        evidence: Mapping[str, object],
        source_tool: str = "nuclei",
    ) -> None:
        dedup = hashlib.sha256("|".join(map(str, key)).encode()).hexdigest()
        finding_id = self._upsert(
            service_id, dedup, cve, rule, priority, intel, cvss, source_tool, Confidence.VALIDATED
        )
        self.findings.append((finding_id, json.dumps(evidence, ensure_ascii=False).encode()))

    def _upsert(  # noqa: PLR0913, PLR0917
        self,
        service_id: uuid.UUID,
        dedup: str,
        cve: str | None,
        rule: str,
        priority: Priority,
        intel: CveIntel,
        cvss: float | None,
        source_tool: str,
        confidence: Confidence,
    ) -> uuid.UUID:
        before = self.conn.execute(
            "SELECT status FROM perimetro.findings WHERE org_id = %s AND dedup_key = %s FOR UPDATE",
            (self.org, dedup),
        ).fetchone()
        row = self.conn.execute(
            "INSERT INTO perimetro.findings (org_id, service_id, dedup_key, cve, rule, "
            "confidence, tier, score, rationale, epss, epss_date, cvss, cvss_version, "
            "kev_version, source_tool) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, "
            "%s, %s, %s, %s, %s, %s) ON CONFLICT (org_id, dedup_key) DO UPDATE SET "
            "last_seen = now(), "
            "tier = EXCLUDED.tier, score = EXCLUDED.score, rationale = EXCLUDED.rationale, "
            "epss = EXCLUDED.epss, epss_date = EXCLUDED.epss_date, "
            "kev_version = EXCLUDED.kev_version, "
            "status = CASE WHEN findings.status = 'corrigido' THEN 'reaberto' "
            "ELSE findings.status END RETURNING id",
            (
                self.org,
                service_id,
                dedup,
                cve,
                rule,
                confidence.value,
                priority.tier,
                priority.score,
                json.dumps(list(priority.rationale)),
                intel.epss,
                intel.epss_date,
                cvss,
                "3.1" if cvss is not None else None,
                intel.kev_version,
                source_tool,
            ),
        ).fetchone()
        finding_id = _returned_id(row)
        self._observe(finding_id, None if before is None else str(before["status"]))
        return finding_id

    def _observe(self, finding_id: uuid.UUID, previous: str | None) -> None:
        """Regista que o achado foi visto neste scan e o que mudou em relação ao anterior."""
        self.conn.execute(
            "INSERT INTO perimetro.finding_observations (org_id, job_id, finding_id) "
            "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (self.org, self.job, finding_id),
        )
        kind = "novo" if previous is None else "reaberto" if previous == "corrigido" else None
        if kind is not None:
            self.conn.execute(
                "INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (self.org, self.job, finding_id, kind),
            )


def _apply(writer: _Writer, tool: m.Tool, target: m.Target, raw: bytes) -> None:
    asset = writer.asset(target)
    if tool is m.Tool.NMAP:
        for svc in parse_nmap_xml(raw, frozenset({target.ip})):
            if svc.state == "open" and svc.protocol == "tcp":
                service_id = writer.service(
                    asset,
                    svc.port,
                    service=svc.service,
                    product=svc.product,
                    version=svc.version,
                    cpes=svc.cpes,
                )
                text = edge.service_text(svc.product, svc.version, svc.cpes)
                writer.edge_product(target, service_id, svc.port, text, "nmap")
                writer.eol_products(target, service_id, svc.port, text, "nmap")
                writer.exposed_service(target, service_id, svc.port, svc.service, svc.product)
    elif tool is m.Tool.HTTPX:
        now = datetime.now(UTC)
        for obs in parse_httpx(raw, target.ip):
            service_id = writer.service(
                asset, obs.port, service=obs.scheme, product=obs.webserver, authoritative=False
            )
            text = edge.service_text(obs.webserver, obs.title, obs.technologies)
            writer.edge_product(target, service_id, obs.port, text, "httpx")
            writer.eol_products(target, service_id, obs.port, text, "httpx")
            for issue in evaluate(obs, target.hostname, now):
                writer.web_issue(target, asset, obs.port, issue)
            writer.web_seen.append((target, asset, protection.Seen(target.hostname, obs)))
    elif tool is m.Tool.NUCLEI:
        for match in parse_nuclei(raw, target.ip):
            if match.severity != "info":  # informativos não são achados
                writer.finding(target, asset, match)
    elif tool is m.Tool.JSSCAN:
        for item in parse_jsscan(raw):
            writer.js_exposure(target, asset, item)
    else:  # pragma: no cover - o plano só traz ferramentas suportadas
        raise _RejectedError(f"ferramenta sem processador: {tool.value}")


_RESOLVE_MISSING = """
WITH fixed AS (
    UPDATE perimetro.findings f SET status = 'corrigido'
    FROM perimetro.services s
    JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    JOIN perimetro.scan_coverage c
      ON c.org_id = a.org_id AND c.job_id = %(job)s
     AND c.hostname = a.hostname AND c.ip = a.ip
    WHERE f.org_id = s.org_id AND f.service_id = s.id
      AND c.tool = f.source_tool
      AND f.status IN ('aberto', 'reaberto')
      AND NOT EXISTS (
          SELECT 1 FROM perimetro.finding_observations o
          WHERE o.org_id = f.org_id AND o.job_id = %(job)s AND o.finding_id = f.id)
    RETURNING f.org_id, f.id
)
INSERT INTO perimetro.finding_events (org_id, job_id, finding_id, kind)
SELECT org_id, %(job)s, id, 'corrigido' FROM fixed
ON CONFLICT DO NOTHING
"""


# Uma entrega por canal ativo quando o scan trouxe achados novos ou reabertos com
# prioridade igual ou acima do limiar do canal ('P1' < 'P2' < ... na ordem do texto).
_QUEUE_ALERTS = """
INSERT INTO perimetro.alert_deliveries (org_id, channel_id, job_id)
SELECT c.org_id, c.id, %(job)s FROM perimetro.alert_channels c
WHERE c.enabled AND EXISTS (
    SELECT 1 FROM perimetro.finding_events e
    JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id
    WHERE e.job_id = %(job)s AND e.kind IN ('novo', 'reaberto') AND f.tier <= c.min_tier)
ON CONFLICT DO NOTHING
"""


def _resolve_missing(conn: Conn, job: uuid.UUID) -> None:
    """Achados abertos que a ferramenta de origem não voltou a ver num alvo que analisou
    mesmo neste scan passam a corrigido. Só corre quando o scan acabou sem falhas: um
    passo que falhou ou um alvo que não respondeu nunca corrige nada. Estados decididos
    por pessoas (risco aceite, falso positivo) não mudam."""
    conn.execute(_RESOLVE_MISSING, {"job": job})


def _finish_job(conn: Conn, job: uuid.UUID, tools: set[m.Tool]) -> None:
    rows = conn.execute(
        "SELECT tool, status FROM perimetro.scan_steps WHERE job_id = %s", (job,)
    ).fetchall()
    done = {str(r["tool"]) for r in rows}
    if done >= {t.value for t in tools}:
        final = "failed" if any(r["status"] != "ok" for r in rows) else "done"
        conn.execute(
            "UPDATE perimetro.scan_jobs SET status = %s, finished_at = now() WHERE id = %s",
            (final, job),
        )
        if final == "done":
            _resolve_missing(conn, job)
            conn.execute(_QUEUE_ALERTS, {"job": job})
    else:
        conn.execute(
            "UPDATE perimetro.scan_jobs SET status = 'running' WHERE id = %s AND status = 'queued'",
            (job,),
        )


def process_result(  # noqa: PLR0913
    db: Database,
    keyring: m.Keyring,
    master: Kek,
    message: ResultMessage,
    *,
    intel: Intel | None = None,
    verify: Callable[..., m.Manifest] = m.verify,
) -> Processed:
    try:
        job = uuid.UUID(message.job_id)
    except ValueError:
        log.warning("relatório com job_id inválido")
        return Processed("rejeitado", "job_id inválido")
    org = _job_org(db, job)
    if org is None:
        log.warning("relatório para scan inexistente ou terminado", extra={"job_id": str(job)})
        return Processed("rejeitado", "scan inexistente ou já terminado")
    try:
        return _process(db, keyring, master, message, job, org, intel or NoIntel(), verify)
    except _RejectedError as exc:
        reason = str(exc)[:200]
        log.warning("relatório rejeitado", extra={"job_id": str(job), "motivo": reason})
        _audit(
            db,
            org,
            "scan.relatorio_rejeitado",
            str(job),
            {"ferramenta": message.tool.value, "motivo": reason},
        )
        return Processed("rejeitado", reason)


def _process(  # noqa: PLR0913, PLR0917
    db: Database,
    keyring: m.Keyring,
    master: Kek,
    message: ResultMessage,
    job: uuid.UUID,
    org: uuid.UUID,
    intel: Intel,
    verify: Callable[..., m.Manifest],
) -> Processed:
    if message.org_id != str(org):
        raise _RejectedError("org_id do worker não corresponde ao scan")
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT domain_id, manifest_token FROM perimetro.scan_jobs WHERE id = %s", (job,)
        ).fetchone()
    if row is None or not isinstance(row["manifest_token"], str):
        raise _RejectedError("scan sem plano guardado")
    try:
        manifest = verify(
            row["manifest_token"], keyring, _NoNonces(), consume=False, allow_expired=True
        )
    except ManifestError as exc:
        raise _RejectedError(f"plano guardado inválido: {exc}") from exc
    if manifest.job_id != str(job) or manifest.org_id != str(org):
        raise _RejectedError("plano guardado não corresponde ao scan")
    pairs = _plan_targets(message, manifest)
    tools = {t for target in manifest.targets for t in target.tools}

    failures = [o for o, _ in pairs if o.ran and o.returncode != 0]
    try:
        with db.tenant(org) as conn:
            status = "falhou" if failures else "ok"
            reason = _step_reason(pairs, failures)
            conn.execute(
                "INSERT INTO perimetro.scan_steps (org_id, job_id, tool, status, reason) "
                "VALUES (%s, %s, %s, %s, %s)",
                (org, job, message.tool.value, status, reason[:200]),
            )
            writer = _Writer(conn, org, job, uuid.UUID(str(row["domain_id"])), intel)
            for outcome, target in pairs:
                if outcome.ran and outcome.returncode == 0:
                    _apply(writer, message.tool, target, _stdout(outcome))
                    conn.execute(
                        "INSERT INTO perimetro.scan_coverage (org_id, job_id, tool, hostname, ip) "
                        "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                        (org, job, message.tool.value, target.hostname, target.ip),
                    )
            if message.tool is m.Tool.HTTPX:
                writer.exposed_origins()
            if writer.findings:
                cipher = tenant_cipher(conn, master, org)
                for finding_id, evidence in writer.findings:
                    conn.execute(
                        "UPDATE perimetro.findings SET evidence_enc = %s WHERE id = %s",
                        (cipher.encrypt("evidence", finding_id, evidence), finding_id),
                    )
            _finish_job(conn, job, tools)
            conn.execute(
                "INSERT INTO perimetro.audit_log (org_id, action, target, details) "
                "VALUES (%s, 'scan.passo_processado', %s, %s)",
                (
                    org,
                    str(job),
                    json.dumps(
                        {
                            "ferramenta": message.tool.value,
                            "estado": status,
                            "servicos": writer.services,
                            "achados": len(writer.findings),
                        }
                    ),
                ),
            )
    except psycopg.errors.UniqueViolation as exc:
        raise _RejectedError("passo já processado (repetido)") from exc
    except ScanOutputError as exc:
        raise _RejectedError(f"saída rejeitada pelo parser: {exc}") from exc
    return Processed(status, reason, writer.services, len(writer.findings))
