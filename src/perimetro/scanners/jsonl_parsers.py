"""Interpretação segura da saída JSONL do httpx e do nuclei.

A saída vem de um worker, que é tratado como não confiável (pode estar comprometido),
e descreve servidores hostis. Por isso:

* limites de tamanho total, número de linhas e tamanho por linha antes do parsing;
* cada linha tem de ser um objeto JSON; uma linha inválida rejeita o passo inteiro
  (fail closed: saída corrompida não é "meio aceite");
* só aceita resultados para o IP do alvo (``expected_ip``): um worker não consegue
  atribuir achados a outro ativo;
* todos os textos passam por ``clean_text`` com limite; URLs por ``safe_url``;
  identificadores (template, CVE, tags) são validados por expressão regular;
* valores extraídos (podem ser credenciais do cliente) ficam truncados: ``redact``.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from perimetro.core.errors import ScanOutputError
from perimetro.core.sanitize import clean_text, safe_url
from perimetro.scanners.secrets import BY_RULE

MAX_HTTPX_BYTES = 5 * 1024 * 1024
MAX_NUCLEI_BYTES = 20 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_HTTPX_LINES = 64
MAX_NUCLEI_LINES = 5000
MAX_EXTRACTED = 10

SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})
_TEMPLATE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


TLS_VERSIONS = frozenset({"ssl30", "tls10", "tls11", "tls12", "tls13"})
MAX_SAN = 100


@dataclass(frozen=True, slots=True)
class TlsInfo:
    version: str  # um de TLS_VERSIONS (versão negociada, a melhor que o servidor aceita)
    not_after: datetime
    self_signed: bool
    subject_cn: str
    subject_an: tuple[str, ...]
    issuer_cn: str


@dataclass(frozen=True, slots=True)
class HttpObservation:
    ip: str
    port: int
    scheme: str
    status_code: int
    title: str
    webserver: str
    technologies: tuple[str, ...]
    tls: TlsInfo | None = None
    # Cabeçalhos de resposta relevantes (nome em minúsculas -> valor limpo e truncado).
    headers: dict[str, str] = field(default_factory=dict)
    cdn_name: str = ""  # httpx -cdn (ADR 0036)
    cdn_type: str = ""  # cdn | waf | cloud
    body_hash: str = ""  # mmh3 do corpo


# Só estes cabeçalhos são guardados; o resto da resposta não interessa e não se retém.
KEPT_HEADERS = (
    "strict_transport_security",
    "content_security_policy",
    # Assinaturas de CDN e WAF (ADR 0036).
    "server",
    "via",
    "cf_ray",
    "x_sucuri_id",
    "x_iinfo",
    "x_amz_cf_id",
    "x_azure_ref",
    "x_served_by",
    "x_akamai_transformed",
    "akamai_grn",
    "x_cdn",
)
_CDN_TYPES = frozenset({"cdn", "waf", "cloud"})
_HASH = re.compile(r"^-?\d{1,20}$")


@dataclass(frozen=True, slots=True)
class NucleiMatch:
    ip: str
    port: int
    template_id: str
    name: str
    severity: str
    tags: tuple[str, ...]
    cves: tuple[str, ...]
    cvss_score: float | None
    matched_at: str
    extracted: tuple[str, ...]


def _lines(data: bytes, max_bytes: int, max_lines: int, tool: str) -> list[dict[str, Any]]:
    if len(data) > max_bytes:
        raise ScanOutputError(f"saída do {tool} acima do limite")
    rows: list[dict[str, Any]] = []
    for raw in data.splitlines():
        if not raw.strip():
            continue
        if len(raw) > MAX_LINE_BYTES:
            raise ScanOutputError(f"linha do {tool} acima do limite")
        if len(rows) >= max_lines:
            raise ScanOutputError(f"demasiadas linhas na saída do {tool}")
        try:
            row = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise ScanOutputError(f"JSON inválido na saída do {tool}") from exc
        if not isinstance(row, dict):
            raise ScanOutputError(f"linha do {tool} não é um objeto")
        rows.append(row)
    return rows


def _canonical_ip(value: object) -> str:
    if not isinstance(value, str):
        raise ScanOutputError("IP em falta")
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError as exc:
        raise ScanOutputError("IP inválido") from exc


def _port(value: object) -> int:
    try:
        port = int(str(value))
    except ValueError as exc:
        raise ScanOutputError("porta não numérica") from exc
    if not 1 <= port <= 65535:
        raise ScanOutputError("porta fora do intervalo")
    return port


def _require_ip(row: dict[str, Any], key: str, expected_ip: str) -> str:
    ip = _canonical_ip(row.get(key))
    if ip != expected_ip:
        raise ScanOutputError(f"resultado para IP fora do plano: {ip}")
    return ip


def _str_list(value: object, pattern: re.Pattern[str], limit: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ScanOutputError("lista esperada")
    items = [v for v in value if isinstance(v, str) and pattern.fullmatch(v)]
    return tuple(dict.fromkeys(items))[:limit]


def parse_httpx(data: bytes, expected_ip: str) -> list[HttpObservation]:
    out: list[HttpObservation] = []
    for row in _lines(data, MAX_HTTPX_BYTES, MAX_HTTPX_LINES, "httpx"):
        ip = _require_ip(row, "host", expected_ip)
        scheme = row.get("scheme")
        if scheme not in ("http", "https"):
            raise ScanOutputError("esquema inválido no httpx")
        status = row.get("status_code")
        if not isinstance(status, int) or not 100 <= status <= 599:
            raise ScanOutputError("código HTTP inválido")
        tech = row.get("tech") or []
        if not isinstance(tech, list):
            raise ScanOutputError("tech tem de ser uma lista")
        out.append(
            HttpObservation(
                ip=ip,
                port=_port(row.get("port")),
                scheme=scheme,
                status_code=status,
                title=clean_text(row.get("title"), 256),
                webserver=clean_text(row.get("webserver"), 256),
                technologies=tuple(dict.fromkeys(clean_text(t, 64) for t in tech[:32] if t)),
                tls=_tls(row.get("tls")) if scheme == "https" else None,
                headers=_headers(row.get("header")),
                cdn_name=clean_text(row.get("cdn_name"), 64).lower() if row.get("cdn") else "",
                cdn_type=_cdn_type(row),
                body_hash=_body_hash(row.get("hash")),
            )
        )
    return out


def _cdn_type(row: dict[str, Any]) -> str:
    value = row.get("cdn_type")
    if not row.get("cdn") or value is None:
        return ""
    if value not in _CDN_TYPES:
        raise ScanOutputError("cdn_type inválido no httpx")
    return str(value)


def _body_hash(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, dict):
        raise ScanOutputError("hash tem de ser um objeto")
    body = value.get("body_mmh3")
    if body is None:
        return ""
    if not isinstance(body, str) or not _HASH.match(body):
        raise ScanOutputError("hash do corpo inválido no httpx")
    return body


def _tls(value: object) -> TlsInfo | None:
    """Dados TLS do httpx (-tls-grab). Ausentes: None. Presentes mas malformados:
    rejeita o passo (fail closed)."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ScanOutputError("tls tem de ser um objeto")
    if value.get("probe_status") is False:
        return None
    version = value.get("tls_version")
    # isinstance antes do "in": uma lista ou um objeto no JSON dava TypeError.
    if not isinstance(version, str) or version not in TLS_VERSIONS:
        raise ScanOutputError("versão TLS desconhecida")
    raw_after = value.get("not_after")
    try:
        not_after = datetime.fromisoformat(str(raw_after).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ScanOutputError("validade do certificado inválida") from exc
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=UTC)
    san = value.get("subject_an") or []
    if not isinstance(san, list):
        raise ScanOutputError("subject_an tem de ser uma lista")
    self_signed = value.get("self_signed", False)
    if not isinstance(self_signed, bool):
        raise ScanOutputError("self_signed tem de ser booleano")
    return TlsInfo(
        version=str(version),
        not_after=not_after,
        self_signed=self_signed,
        subject_cn=clean_text(value.get("subject_cn"), 253),
        subject_an=tuple(clean_text(n, 253).lower() for n in san[:MAX_SAN] if isinstance(n, str)),
        issuer_cn=clean_text(value.get("issuer_cn"), 253),
    )


def _headers(value: object) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ScanOutputError("header tem de ser um objeto")
    return {k: clean_text(value[k], 512) for k in KEPT_HEADERS if isinstance(value.get(k), str)}


def redact(value: object) -> str:
    """Dados extraídos podem ser credenciais do cliente (o template git-config extrai
    utilizador:palavra-passe). Guarda-se só o início e o tamanho: chega para o cliente
    reconhecer o que vazou, sem o Perímetro passar a guardar o segredo."""
    text = clean_text(value, 256)
    if len(text) <= 4:
        return "…"
    return f"{text[:4]}… ({len(text)} car.)"


def _cvss(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanOutputError("CVSS inválido")
    if not 0 <= value <= 10:
        raise ScanOutputError("CVSS fora do intervalo")
    return round(float(value), 1)


def _match_port(row: dict[str, Any], matched_at: str) -> int:
    if row.get("port") is not None:
        return _port(row.get("port"))
    parts = urlsplit(matched_at)
    if parts.port:
        return parts.port
    return 443 if parts.scheme == "https" else 80


def parse_nuclei(data: bytes, expected_ip: str) -> list[NucleiMatch]:
    seen: set[tuple[str, str]] = set()
    out: list[NucleiMatch] = []
    for row in _lines(data, MAX_NUCLEI_BYTES, MAX_NUCLEI_LINES, "nuclei"):
        ip = _require_ip(row, "ip", expected_ip)
        template_id = row.get("template-id")
        if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.fullmatch(template_id):
            raise ScanOutputError("template-id inválido")
        info = row.get("info")
        if not isinstance(info, dict):
            raise ScanOutputError("info em falta no nuclei")
        severity = info.get("severity")
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise ScanOutputError("severidade inválida")
        classification = info.get("classification") or {}
        if not isinstance(classification, dict):
            raise ScanOutputError("classification inválida")
        cves = tuple(
            c.upper()
            for c in _str_list(
                classification.get("cve-id"), re.compile(r"(?i)^cve-\d{4}-\d{4,7}$"), 8
            )
        )
        matched_at = safe_url(row.get("matched-at")) or ""
        key = (template_id, matched_at)
        if key in seen:
            continue  # o nuclei emite uma linha por matcher; um achado por template+URL
        seen.add(key)
        extracted = row.get("extracted-results") or []
        if not isinstance(extracted, list):
            raise ScanOutputError("extracted-results tem de ser uma lista")
        out.append(
            NucleiMatch(
                ip=ip,
                port=_match_port(row, matched_at),
                template_id=template_id,
                name=clean_text(info.get("name"), 256),
                severity=str(severity),
                tags=_str_list(info.get("tags"), _TAG_RE, 16),
                cves=tuple(c for c in cves if _CVE_RE.fullmatch(c)),
                cvss_score=_cvss(classification.get("cvss-score")),
                matched_at=matched_at,
                extracted=tuple(redact(e) for e in extracted[:MAX_EXTRACTED]),
            )
        )
    return out


# jsscan (ADR 0035): o worker já só envia amostras; o processador volta a validar tudo.
MAX_JSSCAN_BYTES = 1024 * 1024
MAX_JSSCAN_LINES = 200
_JS_PATH = re.compile(r"^/[\x21-\x7e]{0,255}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")


@dataclass(frozen=True, slots=True)
class ExposedSecret:
    port: int
    path: str
    rule: str  # do catálogo de scanners/secrets.py
    fingerprint: str
    sample: str


@dataclass(frozen=True, slots=True)
class ExposedSourceMap:
    port: int
    path: str
    sources: int
    has_code: bool


def parse_jsscan(data: bytes) -> list[ExposedSecret | ExposedSourceMap]:
    found: list[ExposedSecret | ExposedSourceMap] = []
    for row in _lines(data, MAX_JSSCAN_BYTES, MAX_JSSCAN_LINES, "jsscan"):
        kind = row.get("tipo")
        if kind == "resumo":
            continue
        port = _port(row.get("porta"))
        path = row.get("url")
        if not isinstance(path, str) or not _JS_PATH.match(path):
            raise ScanOutputError("caminho inválido na saída do jsscan")
        if kind == "segredo":
            rule = row.get("regra")
            fp = row.get("impressao")
            if rule not in BY_RULE or not isinstance(fp, str) or not _FINGERPRINT.match(fp):
                raise ScanOutputError("segredo inválido na saída do jsscan")
            found.append(
                ExposedSecret(port, path, str(rule), fp, clean_text(row.get("amostra"), 64))
            )
        elif kind == "sourcemap":
            sources = row.get("fontes")
            code = row.get("codigo")
            if isinstance(sources, bool) or not isinstance(sources, int) or sources < 0:
                raise ScanOutputError("source map inválido na saída do jsscan")
            if not isinstance(code, bool):
                raise ScanOutputError("source map inválido na saída do jsscan")
            found.append(ExposedSourceMap(port, path, sources, code))
        else:
            raise ScanOutputError("tipo desconhecido na saída do jsscan")
    return found
