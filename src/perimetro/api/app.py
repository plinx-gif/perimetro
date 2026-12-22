"""API HTTP do Perímetro (FastAPI).

Autorização por organização, com três papéis:

* ``viewer``: leitura;
* ``analyst``: leitura e pedidos de scan (e, a seguir, estado de achados);
* ``admin``: tudo o anterior e gestão de domínios e membros.

Um utilizador que não é membro da organização recebe 404 (não revela se a organização
existe); um membro sem o papel exigido recebe 403. A consulta do papel e os dados são
lidos na mesma transação com o contexto RLS da organização, por isso um erro de
autorização na aplicação continua limitado pela RLS.
"""

from __future__ import annotations

import datetime
import ipaddress
import logging
import secrets
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from typing import Annotated, Any, Literal

import psycopg
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from perimetro.api.auth import AuthError, Principal, TokenVerifier
from perimetro.core.crypto import CryptoError
from perimetro.core.domain import is_within_scope, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.core.evidence import readable_fields, seal_context
from perimetro.core.limits import MAX_SCANS_PER_DAY, SCAN_QUOTA_LOCK, scan_quota_key
from perimetro.core.sealed import open_sealed, seal
from perimetro.core.verification import (
    TxtLookup,
    VerificationChallenge,
    VerificationStatus,
    check_challenge,
    new_challenge,
)
from perimetro.db.session import Conn, Database
from perimetro.notifier.guard import UnsafeDestinationError, validate_webhook_url
from perimetro.notifier.send import valid_email
from perimetro.reports.compliance import summarize
from perimetro.reports.csv_export import render_csv
from perimetro.reports.data import MAX_EXPORT_ROWS, Export, load_export
from perimetro.reports.executive import load_executive, render_executive
from perimetro.reports.pdf import MAX_PDF_ROWS, render_pdf
from perimetro.reports.remediation import remedy_for
from perimetro.reports.surface import load_surface, render_surface


class Role(IntEnum):
    VIEWER = 1
    ANALYST = 2
    ADMIN = 3


_ROLE_BY_NAME = {"viewer": Role.VIEWER, "analyst": Role.ANALYST, "admin": Role.ADMIN}

security_log = logging.getLogger("perimetro.security")
_bearer = HTTPBearer(auto_error=False)
_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "não encontrado")
_UNAUTHORIZED = HTTPException(
    status.HTTP_401_UNAUTHORIZED, "não autenticado", headers={"WWW-Authenticate": "Bearer"}
)


@dataclass(frozen=True, slots=True)
class Services:
    db: Database
    verifier: TokenVerifier
    txt_lookup: TxtLookup
    # Chave pública do serviço de alertas: sela os segredos dos webhooks. Sem ela, a API
    # recusa criar webhooks (503). A API nunca tem a chave privada.
    alert_public_key: X25519PublicKey | None = None
    lab: bool = False  # aceita destinos de alerta do laboratório (.invalid)
    evidence_wait: float = 8.0  # segundos à espera de que o processador abra uma prova


@dataclass(frozen=True, slots=True)
class Actor:
    principal: Principal
    user_id: uuid.UUID


# --- Modelos de entrada e saída: campos extra são rejeitados -----------------------


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ErrorOut(StrictModel):
    detail: str


class UnprocessableOut(StrictModel):
    # 422 vem de duas fontes: a validação do FastAPI (lista de erros) e as regras da
    # aplicação (texto). O contrato declara as duas formas.
    detail: str | list[dict[str, Any]]


# Respostas de erro comuns a todas as rotas, para que o OpenAPI descreva o que a API
# devolve de facto (verificado pelo fuzzing em tests/test_api_fuzz.py).
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorOut, "description": "sem sessão válida"},
    403: {"model": ErrorOut, "description": "papel insuficiente"},
    404: {"model": ErrorOut, "description": "não existe ou não é membro"},
    409: {"model": ErrorOut, "description": "conflito com o estado atual"},
    422: {"model": UnprocessableOut, "description": "pedido inválido"},
    429: {"model": ErrorOut, "description": "limite atingido"},
    503: {"model": ErrorOut, "description": "dependência indisponível"},
}


class CsvResponse(Response):
    media_type = "text/csv"


class PdfResponse(Response):
    media_type = "application/pdf"


class DomainCreate(StrictModel):
    name: str = Field(min_length=3, max_length=253)


class DomainOut(StrictModel):
    id: uuid.UUID
    name: str
    status: str
    txt_record_name: str
    txt_record_value: str


class VerifyOut(StrictModel):
    id: uuid.UUID
    status: str
    result: VerificationStatus


class RetestOut(StrictModel):
    scan_id: uuid.UUID
    estado: str  # estado do scan: queued, running, done, failed, cancelled
    # em_curso | corrigido (a ferramenta voltou a ver o alvo e o achado não estava lá) |
    # continua (voltou a ver o achado) | inconclusivo (alvo sem resposta ou passo falhado)
    resultado: Literal["em_curso", "corrigido", "continua", "inconclusivo"]


class DecisionOut(StrictModel):
    tipo: str  # risco_aceite | falso_positivo
    justificacao: str
    decidido_por: str | None  # email de quem decidiu (administrador)
    decidido_em: datetime.datetime
    expira_em: datetime.datetime | None  # só no risco aceite


class DecisionIn(StrictModel):
    tipo: Literal["risco_aceite", "falso_positivo"]
    justificacao: str = Field(min_length=10, max_length=2000)
    # Obrigatória no risco aceite (no máximo 1 ano); proibida no falso positivo.
    expira_em: datetime.date | None = None


Criticality = Literal["baixa", "normal", "alta"]


class AssetContextIn(StrictModel):
    hostname: str = Field(min_length=1, max_length=253)
    criticidade: Criticality
    dono: str = Field(default="", max_length=200)


class AssetOut(StrictModel):
    hostname: str
    criticidade: str
    dono: str
    achados_abertos: int
    pior_prioridade: str | None


MAX_RISK_ACCEPTANCE_DAYS = 365


class FindingOut(StrictModel):
    id: uuid.UUID
    cve: str | None
    rule: str | None
    tier: str
    score: float
    confidence: str
    status: str
    hostname: str  # nome do ativo ou, nos achados de domínio, o nome ou o domínio
    port: int | None  # None: achado do domínio (DNS e email)
    # Prazo por prioridade (ADR 0039): desde que abriu (1.ª vez visto ou última reabertura)
    # mais 3, 7, 30 ou 90 dias. Só achados em aberto têm prazo.
    aberto_desde: datetime.datetime
    prazo: datetime.datetime | None
    prazo_ultrapassado: bool
    reteste: RetestOut | None = None
    # Contexto do ativo (ADR 0045): "tier" já o inclui; "tier_base" é a do motor.
    tier_base: str
    criticidade: str
    dono: str
    decisao: DecisionOut | None = None
    # Sinais que explicam a prioridade (ADR 0051), só de leitura.
    kev: bool
    epss: float | None  # probabilidade de exploração, 0 a 1
    cvss: float | None  # gravidade, 0 a 10


class RecipeOut(StrictModel):
    plataforma: str  # caddy | nginx | apache | dns | geral
    texto: str
    comando: bool  # linha de comandos (certbot...), não configuração


class CorrectionOut(StrictModel):
    titulo: str
    receitas: list[RecipeOut]
    nota: str


class FindingDetailOut(FindingOut):
    first_seen: datetime.datetime
    last_seen: datetime.datetime
    # Como corrigir (ADR 0046); None quando não há receita para a regra.
    correcao: CorrectionOut | None = None
    # Há prova guardada (ADR 0053). O conteúdo pede-se à parte e exige analista.
    tem_prova: bool = False


class EvidenceFieldOut(StrictModel):
    nome: str
    valores: list[str]


class EvidenceOut(StrictModel):
    campos: list[EvidenceFieldOut]


class ControlOut(StrictModel):
    referencial: str  # "ISO 27001" | "NIS2"
    controlo: str
    titulo: str
    achados_abertos: int
    pior_prioridade: str


class ChangeOut(StrictModel):
    kind: str  # novo | corrigido | reaberto
    finding_id: uuid.UUID
    cve: str | None
    rule: str | None
    tier: str
    hostname: str
    port: int | None  # None: achado do domínio (DNS e email, ADR 0034)


class ScanChangesOut(StrictModel):
    scan_id: uuid.UUID
    novos: int
    corrigidos: int
    reabertos: int
    changes: list[ChangeOut]


MAX_CHANGES = 500


class MembershipOut(StrictModel):
    id: uuid.UUID
    name: str
    role: str


class MeOut(StrictModel):
    email: str | None
    organizations: list[MembershipOut]


class ScanCreate(StrictModel):
    domain_id: uuid.UUID
    hostnames: list[Annotated[str, Field(min_length=1, max_length=253)]] = Field(
        min_length=1, max_length=256
    )


class ScheduleIn(StrictModel):
    frequency: Literal["diario", "semanal", "mensal"]
    hostnames: list[Annotated[str, Field(min_length=1, max_length=253)]] = Field(
        min_length=1, max_length=256
    )
    enabled: bool = True


class ScheduleOut(StrictModel):
    id: uuid.UUID
    domain_id: uuid.UUID
    frequency: str
    hostnames: list[str]
    enabled: bool
    next_run: datetime.datetime
    last_run: datetime.datetime | None
    last_result: str


_SCHEDULE_SELECT = (
    "SELECT id, domain_id, frequency, hostnames, enabled, next_run, last_run, last_result "
    "FROM perimetro.scan_schedules WHERE domain_id = %s"
)
_SCHEDULE_LIST = (
    "SELECT id, domain_id, frequency, hostnames, enabled, next_run, last_run, last_result "
    "FROM perimetro.scan_schedules ORDER BY next_run LIMIT 200"
)
_SCHEDULE_UPSERT = (
    "INSERT INTO perimetro.scan_schedules "
    "(org_id, domain_id, hostnames, frequency, enabled, next_run, created_by) "
    "VALUES (%s, %s, %s, %s, %s, now() + interval '1 minute', %s) "
    "ON CONFLICT (org_id, domain_id) DO UPDATE SET hostnames = EXCLUDED.hostnames, "
    "frequency = EXCLUDED.frequency, enabled = EXCLUDED.enabled, "
    "created_by = EXCLUDED.created_by "
    "RETURNING id, domain_id, frequency, hostnames, enabled, next_run, last_run, last_result"
)


MAX_ALERT_CHANNELS = 5


class AlertChannelIn(StrictModel):
    kind: Literal["email", "webhook"]
    target: str = Field(min_length=3, max_length=512)
    min_tier: Literal["P1", "P2", "P3", "P4"] = "P2"


class AlertChannelOut(StrictModel):
    id: uuid.UUID
    kind: str
    target: str
    min_tier: str
    enabled: bool
    last_status: str | None = None
    last_error: str | None = None


class AlertChannelCreated(AlertChannelOut):
    # Só na resposta de criação de um webhook: o segredo HMAC, mostrado uma única vez.
    segredo: str | None = None


class ScanStepOut(StrictModel):
    tool: str
    status: str
    reason: str


class ScanOut(StrictModel):
    id: uuid.UUID
    domain_id: uuid.UUID
    status: str
    reason: str
    hostnames: list[str]
    retest_of: uuid.UUID | None = None
    steps: list[ScanStepOut] = []


# --- Dependências ------------------------------------------------------------------


def _services(request: Request) -> Services:
    services: Services = request.app.state.services
    return services


def current_actor(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Actor:
    if credentials is None or credentials.scheme.lower() != "bearer":
        security_log.warning(
            "autenticação em falta",
            extra={"ip": _client_ip(request), "rota": _log_safe(request.url.path)},
        )
        raise _UNAUTHORIZED
    services = _services(request)
    try:
        principal = services.verifier.verify(credentials.credentials)
    except AuthError as exc:
        # Motivo genérico (o do AuthError), nunca o token.
        security_log.warning(
            "autenticação recusada",
            extra={
                "ip": _client_ip(request),
                "rota": _log_safe(request.url.path),
                "motivo": _log_safe(exc),
            },
        )
        raise _UNAUTHORIZED from None
    user_id = services.db.resolve_user(principal.issuer, principal.subject, principal.email)
    return Actor(principal=principal, user_id=user_id)


def _session_is_valid(request: Request) -> bool:
    """Verifica o token sem tocar na base de dados. Serve para que um pedido sem sessão
    válida receba 401 mesmo quando o corpo ou os parâmetros são inválidos: sem isto, o
    FastAPI validava o pedido antes da autenticação e respondia 422/400 a anónimos."""
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    try:
        _services(request).verifier.verify(token.strip())
    except AuthError:
        return False
    return True


def _unauthorized_response(request: Request) -> JSONResponse:
    security_log.warning(
        "pedido inválido sem sessão válida",
        extra={"ip": _client_ip(request), "rota": _log_safe(request.url.path)},
    )
    return JSONResponse(
        {"detail": _UNAUTHORIZED.detail},
        status_code=status.HTTP_401_UNAUTHORIZED,
        headers=_UNAUTHORIZED.headers,
    )


ActorDep = Annotated[Actor, Depends(current_actor)]
OrgId = Annotated[uuid.UUID, Path()]


@contextmanager
def org_transaction(
    services: Services, actor: Actor, org_id: uuid.UUID, minimum: Role
) -> Iterator[Conn]:
    """Abre a transação com contexto RLS e exige o papel mínimo na organização."""
    with services.db.tenant(org_id, actor.user_id) as conn:
        row = conn.execute(
            "SELECT role FROM perimetro.memberships WHERE org_id = %s AND user_id = %s",
            (org_id, actor.user_id),
        ).fetchone()
        if row is None:
            security_log.warning(
                "acesso a organização sem ser membro",
                extra={"user_id": str(actor.user_id), "org_id": _log_safe(org_id)},
            )
            raise _NOT_FOUND
        if _ROLE_BY_NAME[str(row["role"])] < minimum:
            security_log.warning(
                "papel insuficiente",
                extra={
                    "user_id": str(actor.user_id),
                    "org_id": _log_safe(org_id),
                    "exigido": minimum.name,
                },
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "papel insuficiente")
        yield conn


def _log_safe(value: object) -> str:
    """Sem quebras de linha (o JsonFormatter já escapa tudo; isto é defesa em
    profundidade e torna a sanitização visível à análise estática)."""
    return str(value).replace("\r", "").replace("\n", "")[:256]


def _client_ip(request: Request) -> str | None:
    """IP do cliente como o servidor ASGI o vê. Atrás do Caddy (fase 1d), o uvicorn tem
    de confiar só no IP do proxy (--forwarded-allow-ips) para isto ser o IP real."""
    host = request.client.host if request.client else None
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


def audit(  # noqa: PLR0913, PLR0917 - todos os campos do registo
    conn: Conn, request: Request, org_id: uuid.UUID, actor: Actor, action: str, target: str
) -> None:
    conn.execute(
        "INSERT INTO perimetro.audit_log (org_id, actor_user_id, action, target, source_ip) "
        "VALUES (%s, %s, %s, %s, %s)",
        (org_id, actor.user_id, action, target[:512], _client_ip(request)),
    )


def _scan_hostnames(raw: list[str], scope: str) -> list[str]:
    """Normaliza e exige que cada nome pertença ao domínio verificado. O planeador volta
    a aplicar a mesma regra (e as restantes) antes de assinar o plano."""
    out: list[str] = []
    for value in raw:
        try:
            name = normalize_hostname(value)
        except InvalidDomainError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "nome inválido") from None
        if not is_within_scope(name, scope):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "nome fora do domínio verificado"
            )
        out.append(name)
    return list(dict.fromkeys(out))


def _enqueue_scan(  # noqa: PLR0913, PLR0917 - os campos do pedido e da auditoria
    conn: Conn,
    request: Request,
    actor: Actor,
    org_id: uuid.UUID,
    domain_id: uuid.UUID,
    hostnames: list[str],
    retest_of: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Põe um scan na fila com o limite diário da organização. A unicidade de um scan
    ativo por domínio fica para a BD (UniqueViolation, tratada por quem chama)."""
    # Serializa os pedidos da organização (API e agendador): sem isto, pedidos
    # simultâneos para domínios diferentes contavam abaixo do limite e passavam-no.
    conn.execute(SCAN_QUOTA_LOCK, (scan_quota_key(org_id),))
    recent = conn.execute(
        "SELECT count(*) AS n FROM perimetro.scan_jobs "
        "WHERE created_at > now() - interval '24 hours'"
    ).fetchone()
    if recent is not None and int(str(recent["n"])) >= MAX_SCANS_PER_DAY:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "limite diário de scans atingido")
    row = conn.execute(
        "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, hostnames, retest_of) "
        "VALUES (%s, %s, %s, %s, %s) "
        "RETURNING id, domain_id, status, reason, hostnames, retest_of",
        (org_id, domain_id, actor.user_id, hostnames, retest_of),
    ).fetchone()
    if row is None:  # pragma: no cover - o RETURNING devolve sempre a linha
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
    return row


# Último re-teste de cada achado e o que esse scan concluiu sobre ele (ADR 0038): o mesmo
# LEFT JOIN LATERAL (alias "rt") nas duas consultas de achados. Fica repetido em texto
# fixo de propósito: nenhuma consulta é montada a partir de pedaços.
_FINDINGS_LIST = """
SELECT f.id, f.cve, f.rule, f.tier, f.score, f.confidence, f.status, f.first_seen,
       f.last_seen, f.kev_version, f.epss, f.cvss, s.port,
       coalesce(a.hostname, f.hostname, d.name) AS hostname,
       coalesce(a.domain_id, f.domain_id) AS domain_id, d.name AS domain, d.status AS dstatus,
       op.aberto_desde,
       CASE WHEN f.status IN ('aberto', 'reaberto')
            THEN op.aberto_desde + perimetro.tier_deadline(f.tier) END AS prazo,
       f.tier_base, coalesce(ac.criticality, 'normal') AS criticidade,
       coalesce(ac.owner, '') AS dono, rt.*, dc.*
FROM perimetro.findings f
LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
JOIN perimetro.domains d ON d.org_id = f.org_id AND d.id = coalesce(a.domain_id, f.domain_id)
CROSS JOIN LATERAL (
    SELECT perimetro.finding_opened_at(f.org_id, f.id, f.first_seen) AS aberto_desde
) op
LEFT JOIN LATERAL (
    SELECT j.id AS rt_id, j.status AS rt_status,
           (SELECT e.kind FROM perimetro.finding_events e
            WHERE e.job_id = j.id AND e.finding_id = f.id) AS rt_event,
           EXISTS (SELECT 1 FROM perimetro.finding_observations o
                   WHERE o.job_id = j.id AND o.finding_id = f.id) AS rt_seen
    FROM perimetro.scan_jobs j WHERE j.org_id = f.org_id AND j.retest_of = f.id
    ORDER BY j.created_at DESC LIMIT 1
) rt ON true
LEFT JOIN perimetro.asset_context ac
  ON ac.org_id = f.org_id AND ac.hostname = coalesce(a.hostname, f.hostname, d.name)
LEFT JOIN LATERAL (
    SELECT x.kind AS dc_kind, x.justification AS dc_justification, x.decided_at AS dc_at,
           x.expires_at AS dc_expires, u.email AS dc_by
    FROM perimetro.finding_decisions x
    LEFT JOIN perimetro.users u ON u.id = x.decided_by
    WHERE x.org_id = f.org_id AND x.finding_id = f.id AND x.ended_at IS NULL
) dc ON true
ORDER BY f.tier, f.score DESC, f.id LIMIT %s
"""


def _retest_out(row: dict[str, Any]) -> RetestOut | None:
    if row["rt_id"] is None:
        return None
    state = str(row["rt_status"])
    result: Literal["em_curso", "corrigido", "continua", "inconclusivo"]
    if row["rt_event"] == "corrigido":
        result = "corrigido"
    elif row["rt_seen"]:
        result = "continua"
    elif state in {"queued", "running"}:
        result = "em_curso"
    else:
        result = "inconclusivo"
    return RetestOut(scan_id=row["rt_id"], estado=state, resultado=result)


_NO_EVIDENCE = HTTPException(
    status.HTTP_409_CONFLICT, "este achado não tem prova guardada (apagada ao fim de 90 dias)"
)
_EVIDENCE_UNAVAILABLE = HTTPException(
    status.HTTP_503_SERVICE_UNAVAILABLE, "a prova não pôde ser aberta agora; tente outra vez"
)
_EVIDENCE_ERRORS = {
    "sem_prova": _NO_EVIDENCE,
    "limite": HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS, "limite de provas abertas por hora atingido"
    ),
    "recusada": HTTPException(status.HTTP_403_FORBIDDEN, "papel insuficiente"),
}


def _wait_evidence(
    services: Services, actor: Actor, org_id: uuid.UUID, request_id: uuid.UUID
) -> bytes:
    """Espera pela resposta do processador, com uma transação curta por consulta (nunca
    prende uma ligação à BD), e apaga o conteúdo selado assim que o recebe."""
    deadline = time.monotonic() + services.evidence_wait
    while True:
        with services.db.tenant(org_id, actor.user_id) as conn:
            row = conn.execute(
                "SELECT status, sealed FROM perimetro.evidence_requests WHERE id = %s",
                (request_id,),
            ).fetchone()
            if row is not None and isinstance(row["sealed"], bytes):
                conn.execute(
                    "UPDATE perimetro.evidence_requests SET sealed = NULL WHERE id = %s",
                    (request_id,),
                )
                return row["sealed"]
        if row is None or row["status"] != "pendente":
            state = "erro" if row is None else str(row["status"])
            raise _EVIDENCE_ERRORS.get(state, _EVIDENCE_UNAVAILABLE)
        if time.monotonic() >= deadline:
            raise _EVIDENCE_UNAVAILABLE
        time.sleep(0.15)


def _finding_fields(
    model: type[BaseModel], row: dict[str, Any], now: datetime.datetime
) -> dict[str, Any]:
    fields = {k: v for k, v in row.items() if k in model.model_fields}
    due = row["prazo"]
    late = isinstance(due, datetime.datetime) and due < now
    return {
        **fields,
        "prazo_ultrapassado": late,
        "kev": row["kev_version"] is not None,
        "reteste": _retest_out(row),
        "decisao": _decision_out(row),
    }


def _decision_out(row: dict[str, Any]) -> DecisionOut | None:
    if row.get("dc_kind") is None:
        return None
    return DecisionOut(
        tipo=str(row["dc_kind"]),
        justificacao=str(row["dc_justification"]),
        decidido_por=None if row["dc_by"] is None else str(row["dc_by"]),
        decidido_em=row["dc_at"],
        expira_em=row["dc_expires"],
    )


# Nome e domínio de um achado: o do ativo (achado de serviço) ou o do próprio achado
# (achado de domínio, ADR 0034).
_FINDING_SUBJECT = """
SELECT f.id, f.cve, f.rule, f.tier, f.score, f.confidence, f.status, f.first_seen,
       f.last_seen, f.kev_version, f.epss, f.cvss, s.port,
       coalesce(a.hostname, f.hostname, d.name) AS hostname,
       coalesce(a.domain_id, f.domain_id) AS domain_id, d.name AS domain, d.status AS dstatus,
       op.aberto_desde,
       CASE WHEN f.status IN ('aberto', 'reaberto')
            THEN op.aberto_desde + perimetro.tier_deadline(f.tier) END AS prazo,
       f.tier_base, coalesce(ac.criticality, 'normal') AS criticidade,
       coalesce(ac.owner, '') AS dono,
       f.evidence_enc IS NOT NULL AS tem_prova, rt.*, dc.*
FROM perimetro.findings f
LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
JOIN perimetro.domains d ON d.org_id = f.org_id AND d.id = coalesce(a.domain_id, f.domain_id)
CROSS JOIN LATERAL (
    SELECT perimetro.finding_opened_at(f.org_id, f.id, f.first_seen) AS aberto_desde
) op
LEFT JOIN LATERAL (
    SELECT j.id AS rt_id, j.status AS rt_status,
           (SELECT e.kind FROM perimetro.finding_events e
            WHERE e.job_id = j.id AND e.finding_id = f.id) AS rt_event,
           EXISTS (SELECT 1 FROM perimetro.finding_observations o
                   WHERE o.job_id = j.id AND o.finding_id = f.id) AS rt_seen
    FROM perimetro.scan_jobs j WHERE j.org_id = f.org_id AND j.retest_of = f.id
    ORDER BY j.created_at DESC LIMIT 1
) rt ON true
LEFT JOIN perimetro.asset_context ac
  ON ac.org_id = f.org_id AND ac.hostname = coalesce(a.hostname, f.hostname, d.name)
LEFT JOIN LATERAL (
    SELECT x.kind AS dc_kind, x.justification AS dc_justification, x.decided_at AS dc_at,
           x.expires_at AS dc_expires, u.email AS dc_by
    FROM perimetro.finding_decisions x
    LEFT JOIN perimetro.users u ON u.id = x.decided_by
    WHERE x.org_id = f.org_id AND x.finding_id = f.id AND x.ended_at IS NULL
) dc ON true
WHERE f.id = %s
"""


def _retest_hostnames(row: dict[str, Any]) -> list[str]:
    """O nome do achado; para achados de domínio sem nome válido (SPF, DMARC), o próprio
    domínio. As verificações de DNS correm sempre com o scan."""
    scope = str(row["domain"])
    host = row["hostname"]
    if host is not None:
        try:
            return _scan_hostnames([str(host)], scope)
        except HTTPException:
            pass
    return [scope]


# Nome de cada achado (o do ativo, o do achado de domínio ou o domínio): a mesma
# expressão que o gatilho apply_asset_context usa (migração 0018).
_RECOMPUTE_TIERS = """
UPDATE perimetro.findings f SET tier = f.tier_base
WHERE f.id IN (
    SELECT g.id FROM perimetro.findings g
    LEFT JOIN perimetro.services s ON s.org_id = g.org_id AND s.id = g.service_id
    LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    LEFT JOIN perimetro.domains d ON d.org_id = g.org_id AND d.id = g.domain_id
    WHERE coalesce(a.hostname, g.hostname, d.name) = %s)
"""

# Texto fixo repetido de propósito: nenhuma consulta é montada a partir de pedaços.
_ASSETS_LIST = """
WITH named AS (
    SELECT coalesce(a.hostname, f.hostname, d.name) AS hostname, f.status, f.tier
    FROM perimetro.findings f
    LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
    LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    LEFT JOIN perimetro.domains d ON d.org_id = f.org_id AND d.id = f.domain_id
    UNION ALL SELECT hostname, NULL, NULL FROM perimetro.assets
    UNION ALL SELECT hostname, NULL, NULL FROM perimetro.asset_context
)
SELECT n.hostname, coalesce(c.criticality, 'normal') AS criticidade,
       coalesce(c.owner, '') AS dono,
       count(*) FILTER (WHERE n.status IN ('aberto', 'reaberto')) AS achados_abertos,
       min(n.tier) FILTER (WHERE n.status IN ('aberto', 'reaberto')) AS pior_prioridade
FROM named n
LEFT JOIN perimetro.asset_context c
  ON c.org_id = perimetro.current_org() AND c.hostname = n.hostname
GROUP BY n.hostname, c.criticality, c.owner
ORDER BY 5 NULLS LAST, n.hostname LIMIT 1000
"""
_ASSET_ONE = """
WITH named AS (
    SELECT coalesce(a.hostname, f.hostname, d.name) AS hostname, f.status, f.tier
    FROM perimetro.findings f
    LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id
    LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    LEFT JOIN perimetro.domains d ON d.org_id = f.org_id AND d.id = f.domain_id
    UNION ALL SELECT hostname, NULL, NULL FROM perimetro.assets
    UNION ALL SELECT hostname, NULL, NULL FROM perimetro.asset_context
)
SELECT n.hostname, coalesce(c.criticality, 'normal') AS criticidade,
       coalesce(c.owner, '') AS dono,
       count(*) FILTER (WHERE n.status IN ('aberto', 'reaberto')) AS achados_abertos,
       min(n.tier) FILTER (WHERE n.status IN ('aberto', 'reaberto')) AS pior_prioridade
FROM named n
LEFT JOIN perimetro.asset_context c
  ON c.org_id = perimetro.current_org() AND c.hostname = n.hostname
WHERE n.hostname = %s
GROUP BY n.hostname, c.criticality, c.owner
"""


def _domain_out(row: dict[str, Any]) -> DomainOut:
    challenge = VerificationChallenge(domain=str(row["name"]), token=str(row["token"]))
    return DomainOut(
        id=row["id"],
        name=challenge.domain,
        status=str(row["status"]),
        txt_record_name=challenge.record_name,
        txt_record_value=challenge.record_value,
    )


# --- Aplicação ---------------------------------------------------------------------


def create_app(services: Services) -> FastAPI:  # noqa: PLR0915 - registo das rotas
    app = FastAPI(
        title="Perímetro",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        responses=_ERRORS,
    )
    app.state.services = services

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[..., Any]) -> Any:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> Response:
        if request.url.path.startswith("/v1/") and not _session_is_valid(request):
            return _unauthorized_response(request)
        return await request_validation_exception_handler(request, exc)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> Response:
        # 400 de corpo ilegível também é decidido antes das dependências.
        if (
            exc.status_code == status.HTTP_400_BAD_REQUEST
            and request.url.path.startswith("/v1/")
            and not _session_is_valid(request)
        ):
            return _unauthorized_response(request)
        return await http_exception_handler(request, exc)

    @app.exception_handler(psycopg.errors.InsufficientPrivilege)
    def _rls_denied(_: Request, __: Exception) -> JSONResponse:
        # Uma violação de RLS que chegue aqui é um erro da aplicação: nunca 500 com detalhe.
        return JSONResponse({"detail": "não encontrado"}, status_code=404)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/me")
    def me(actor: ActorDep, request: Request) -> MeOut:
        # Sem organização corrente: a função devolve só as memberships do utilizador.
        with _services(request).db.identity() as conn:
            conn.execute("SELECT set_config('app.user_id', %s, true)", (str(actor.user_id),))
            rows = conn.execute(
                "SELECT org_id AS id, name, role FROM perimetro.my_organizations()"
            ).fetchall()
        return MeOut(
            email=actor.principal.email,
            organizations=[MembershipOut.model_validate(r) for r in rows],
        )

    @app.get("/v1/orgs/{org_id}/domains")
    def list_domains(org_id: OrgId, actor: ActorDep, request: Request) -> list[DomainOut]:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(
                "SELECT id, name, token, status FROM perimetro.domains ORDER BY name LIMIT 500"
            ).fetchall()
        return [_domain_out(r) for r in rows]

    @app.post("/v1/orgs/{org_id}/domains", status_code=status.HTTP_201_CREATED)
    def create_domain(
        org_id: OrgId, body: DomainCreate, actor: ActorDep, request: Request
    ) -> DomainOut:
        # Autoriza primeiro: quem não é admin não obtém sequer o resultado da validação.
        try:
            with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
                try:
                    challenge = new_challenge(body.name)
                except InvalidDomainError:
                    raise HTTPException(
                        status.HTTP_422_UNPROCESSABLE_CONTENT, "domínio inválido ou sufixo público"
                    ) from None
                row = conn.execute(
                    "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, %s, %s) "
                    "RETURNING id, name, token, status",
                    (org_id, challenge.domain, challenge.token),
                ).fetchone()
                audit(conn, request, org_id, actor, "domain.create", challenge.domain)
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status.HTTP_409_CONFLICT, "domínio já registado") from None
        if row is None:
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
        return _domain_out(row)

    @app.post("/v1/orgs/{org_id}/domains/{domain_id}/verify")
    def verify_domain(
        org_id: OrgId, domain_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> VerifyOut:
        services = _services(request)
        with org_transaction(services, actor, org_id, Role.ADMIN) as conn:
            row = conn.execute(
                "SELECT name, token, status FROM perimetro.domains WHERE id = %s",
                (domain_id,),
            ).fetchone()
        if row is None:
            raise _NOT_FOUND
        challenge = VerificationChallenge(domain=str(row["name"]), token=str(row["token"]))
        # A consulta DNS corre fora da transação, para não a manter aberta durante a rede.
        result = check_challenge(challenge, services.txt_lookup)
        if result is VerificationStatus.ERROR:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "resolver DNS indisponível")
        with org_transaction(services, actor, org_id, Role.ADMIN) as conn:
            if result is VerificationStatus.VERIFIED:
                updated = conn.execute(
                    "UPDATE perimetro.domains SET status = 'verified', verified_at = now(), "
                    "last_checked_at = now() WHERE id = %s AND token = %s RETURNING status",
                    (domain_id, challenge.token),
                ).fetchone()
            else:
                updated = conn.execute(
                    "UPDATE perimetro.domains SET last_checked_at = now() "
                    "WHERE id = %s AND token = %s RETURNING status",
                    (domain_id, challenge.token),
                ).fetchone()
            if updated is None:  # removido ou com novo token entretanto
                raise _NOT_FOUND
            audit(conn, request, org_id, actor, f"domain.verify.{result.value}", challenge.domain)
        return VerifyOut(id=domain_id, status=str(updated["status"]), result=result)

    @app.post("/v1/orgs/{org_id}/scans", status_code=status.HTTP_202_ACCEPTED)
    def create_scan(org_id: OrgId, body: ScanCreate, actor: ActorDep, request: Request) -> ScanOut:
        try:
            with org_transaction(_services(request), actor, org_id, Role.ANALYST) as conn:
                domain = conn.execute(
                    "SELECT name, status FROM perimetro.domains WHERE id = %s",
                    (body.domain_id,),
                ).fetchone()
                if domain is None:
                    raise _NOT_FOUND
                if domain["status"] != "verified":
                    raise HTTPException(status.HTTP_409_CONFLICT, "domínio não verificado")
                hostnames = _scan_hostnames(body.hostnames, str(domain["name"]))
                row = _enqueue_scan(conn, request, actor, org_id, body.domain_id, hostnames)
                audit(conn, request, org_id, actor, "scan.create", str(domain["name"]))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "já existe um scan ativo para este domínio"
            ) from None
        return ScanOut.model_validate(row)

    @app.get("/v1/orgs/{org_id}/alerts")
    def list_alerts(org_id: OrgId, actor: ActorDep, request: Request) -> list[AlertChannelOut]:
        with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
            rows = conn.execute(
                "SELECT c.id, c.kind, c.target, c.min_tier, c.enabled, "
                "d.status AS last_status, d.last_error FROM perimetro.alert_channels c "
                "LEFT JOIN LATERAL (SELECT status, last_error FROM perimetro.alert_deliveries "
                "WHERE channel_id = c.id ORDER BY created_at DESC LIMIT 1) d ON true "
                "ORDER BY c.created_at"
            ).fetchall()
        return [AlertChannelOut.model_validate(r) for r in rows]

    @app.post("/v1/orgs/{org_id}/alerts", status_code=status.HTTP_201_CREATED)
    def create_alert(
        org_id: OrgId, body: AlertChannelIn, actor: ActorDep, request: Request
    ) -> AlertChannelCreated:
        services = _services(request)
        target = body.target.strip()
        where = target
        if body.kind == "email":
            if not valid_email(target):
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "email inválido")
        else:
            try:
                where = validate_webhook_url(target, lab=services.lab).hostname
            except UnsafeDestinationError as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
            if services.alert_public_key is None:
                raise HTTPException(
                    status.HTTP_503_SERVICE_UNAVAILABLE, "webhooks indisponíveis nesta instalação"
                )
        channel_id = uuid.uuid4()
        secret = secrets.token_urlsafe(32) if body.kind == "webhook" else None
        sealed = (
            seal(services.alert_public_key, channel_id.bytes, secret.encode())
            if secret is not None and services.alert_public_key is not None
            else None
        )
        with org_transaction(services, actor, org_id, Role.ADMIN) as conn:
            # Serializa as criações da organização: o limite vale mesmo com pedidos paralelos.
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"alertas:{org_id}",)
            )
            count = conn.execute("SELECT count(*) AS n FROM perimetro.alert_channels").fetchone()
            if count is not None and int(str(count["n"])) >= MAX_ALERT_CHANNELS:
                raise HTTPException(status.HTTP_409_CONFLICT, "limite de canais de alerta")
            row = conn.execute(
                "INSERT INTO perimetro.alert_channels "
                "(id, org_id, kind, target, secret_sealed, min_tier, created_by) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s) "
                "RETURNING id, kind, target, min_tier, enabled",
                (channel_id, org_id, body.kind, target, sealed, body.min_tier, actor.user_id),
            ).fetchone()
            # Só o nome do servidor: o caminho de muitos webhooks (Slack, Teams) é um token.
            audit(conn, request, org_id, actor, "alert.create", f"{body.kind} {where}"[:200])
        if row is None:
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
        return AlertChannelCreated.model_validate({**row, "segredo": secret})

    @app.delete("/v1/orgs/{org_id}/alerts/{channel_id}", status_code=204)
    def delete_alert(
        org_id: OrgId, channel_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
            gone = conn.execute(
                "DELETE FROM perimetro.alert_channels WHERE id = %s RETURNING kind, target",
                (channel_id,),
            ).fetchone()
            if gone is None:
                raise _NOT_FOUND
            audit(conn, request, org_id, actor, "alert.delete", str(channel_id))
        return Response(status_code=204)

    @app.get("/v1/orgs/{org_id}/schedules")
    def list_schedules(org_id: OrgId, actor: ActorDep, request: Request) -> list[ScheduleOut]:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(_SCHEDULE_LIST).fetchall()
        return [ScheduleOut.model_validate(r) for r in rows]

    @app.get("/v1/orgs/{org_id}/domains/{domain_id}/schedule")
    def get_schedule(
        org_id: OrgId, domain_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> ScheduleOut:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            row = conn.execute(_SCHEDULE_SELECT, (domain_id,)).fetchone()
        if row is None:
            raise _NOT_FOUND
        return ScheduleOut.model_validate(row)

    @app.put("/v1/orgs/{org_id}/domains/{domain_id}/schedule")
    def put_schedule(
        org_id: OrgId, domain_id: uuid.UUID, body: ScheduleIn, actor: ActorDep, request: Request
    ) -> ScheduleOut:
        """Cria ou altera o agendamento do domínio. Quem grava passa a ser o responsável:
        os scans agendados correm em seu nome e param se perder o papel."""
        with org_transaction(_services(request), actor, org_id, Role.ANALYST) as conn:
            domain = conn.execute(
                "SELECT name, status FROM perimetro.domains WHERE id = %s", (domain_id,)
            ).fetchone()
            if domain is None:
                raise _NOT_FOUND
            if domain["status"] != "verified":
                raise HTTPException(status.HTTP_409_CONFLICT, "domínio não verificado")
            hostnames = _scan_hostnames(body.hostnames, str(domain["name"]))
            row = conn.execute(
                _SCHEDULE_UPSERT,
                (org_id, domain_id, hostnames, body.frequency, body.enabled, actor.user_id),
            ).fetchone()
            audit(
                conn,
                request,
                org_id,
                actor,
                "schedule.put",
                f"{domain['name']} {body.frequency} {'ativo' if body.enabled else 'parado'}",
            )
        if row is None:
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
        return ScheduleOut.model_validate(row)

    @app.delete("/v1/orgs/{org_id}/domains/{domain_id}/schedule", status_code=204)
    def delete_schedule(
        org_id: OrgId, domain_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.ANALYST) as conn:
            gone = conn.execute(
                "DELETE FROM perimetro.scan_schedules WHERE domain_id = %s RETURNING id",
                (domain_id,),
            ).fetchone()
            if gone is None:
                raise _NOT_FOUND
            audit(conn, request, org_id, actor, "schedule.delete", str(domain_id))
        return Response(status_code=204)

    @app.get("/v1/orgs/{org_id}/scans")
    def list_scans(org_id: OrgId, actor: ActorDep, request: Request) -> list[ScanOut]:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(
                "SELECT id, domain_id, status, reason, hostnames, retest_of "
                "FROM perimetro.scan_jobs "
                "ORDER BY created_at DESC LIMIT 100"
            ).fetchall()
        return [ScanOut.model_validate(r) for r in rows]

    @app.get("/v1/orgs/{org_id}/scans/{scan_id}")
    def get_scan(org_id: OrgId, scan_id: uuid.UUID, actor: ActorDep, request: Request) -> ScanOut:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            row = conn.execute(
                "SELECT id, domain_id, status, reason, hostnames, retest_of "
                "FROM perimetro.scan_jobs "
                "WHERE id = %s",
                (scan_id,),
            ).fetchone()
            steps = conn.execute(
                "SELECT tool, status, reason FROM perimetro.scan_steps WHERE job_id = %s "
                "ORDER BY received_at",
                (scan_id,),
            ).fetchall()
        if row is None:
            raise _NOT_FOUND
        return ScanOut.model_validate({**row, "steps": steps})

    @app.get("/v1/orgs/{org_id}/scans/{scan_id}/changes")
    def scan_changes(
        org_id: OrgId, scan_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> ScanChangesOut:
        """O que mudou neste scan em relação aos anteriores: achados novos, corrigidos e
        reabertos. Os totais contam tudo; a lista traz no máximo MAX_CHANGES, por
        prioridade."""
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            if (
                conn.execute(
                    "SELECT 1 FROM perimetro.scan_jobs WHERE id = %s", (scan_id,)
                ).fetchone()
                is None
            ):
                raise _NOT_FOUND
            counts = conn.execute(
                "SELECT kind, count(*) AS n FROM perimetro.finding_events WHERE job_id = %s "
                "GROUP BY kind",
                (scan_id,),
            ).fetchall()
            rows = conn.execute(
                "SELECT e.kind, f.id AS finding_id, f.cve, f.rule, f.tier, "
                "coalesce(a.hostname, f.hostname, dm.name) AS hostname, s.port "
                "FROM perimetro.finding_events e "
                "JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id "
                "LEFT JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id "
                "LEFT JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id "
                "LEFT JOIN perimetro.domains dm ON dm.org_id = f.org_id AND dm.id = f.domain_id "
                "WHERE e.job_id = %s ORDER BY f.tier, f.score DESC, 6, s.port NULLS FIRST "
                "LIMIT %s",
                (scan_id, MAX_CHANGES),
            ).fetchall()
        n = {str(r["kind"]): int(str(r["n"])) for r in counts}
        return ScanChangesOut(
            scan_id=scan_id,
            novos=n.get("novo", 0),
            corrigidos=n.get("corrigido", 0),
            reabertos=n.get("reaberto", 0),
            changes=[ChangeOut.model_validate(r) for r in rows],
        )

    @app.get("/v1/orgs/{org_id}/findings")
    def list_findings(
        org_id: OrgId,
        actor: ActorDep,
        request: Request,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[FindingOut]:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(
                _FINDINGS_LIST,
                (limit,),
            ).fetchall()
        now = datetime.datetime.now(datetime.UTC)
        return [FindingOut.model_validate(_finding_fields(FindingOut, r, now)) for r in rows]

    @app.get("/v1/orgs/{org_id}/findings/{finding_id}")
    def get_finding(
        org_id: OrgId, finding_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> FindingDetailOut:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            row = conn.execute(_FINDING_SUBJECT, (finding_id,)).fetchone()
            if row is None:
                raise _NOT_FOUND
        fix = remedy_for(
            None if row["rule"] is None else str(row["rule"]),
            None if row["cve"] is None else str(row["cve"]),
            kev=row["kev_version"] is not None,
            host=str(row["hostname"]),
            dominio=str(row["domain"]),
        )
        correction = (
            None
            if fix is None
            else CorrectionOut(
                titulo=fix.titulo,
                receitas=[
                    RecipeOut(plataforma=r.plataforma, texto=r.texto, comando=r.comando)
                    for r in fix.receitas
                ],
                nota=fix.nota,
            )
        )
        return FindingDetailOut.model_validate(
            {
                **_finding_fields(FindingDetailOut, row, datetime.datetime.now(datetime.UTC)),
                "correcao": correction,
            }
        )

    @app.post("/v1/orgs/{org_id}/findings/{finding_id}/evidence")
    def open_evidence(
        org_id: OrgId, finding_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> EvidenceOut:
        """Prova de um achado (ADR 0053). A API não tem a KEK: pede ao processador que a
        decifre e a sele para uma chave que só existe durante este pedido. POST, porque
        cada abertura fica na auditoria."""
        svc = _services(request)
        private = X25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        request_id = uuid.uuid4()
        with org_transaction(svc, actor, org_id, Role.ANALYST) as conn:
            row = conn.execute(
                "SELECT evidence_enc IS NOT NULL AS has FROM perimetro.findings WHERE id = %s",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise _NOT_FOUND
            if not row["has"]:
                raise _NO_EVIDENCE
            conn.execute(
                "INSERT INTO perimetro.evidence_requests "
                "(id, org_id, finding_id, requested_by, recipient) VALUES (%s, %s, %s, %s, %s)",
                (request_id, org_id, finding_id, actor.user_id, public),
            )
            audit(conn, request, org_id, actor, "finding.prova_pedida", str(finding_id))
        blob = _wait_evidence(svc, actor, org_id, request_id)
        try:
            plain = open_sealed(private, seal_context(request_id, org_id, finding_id), blob)
            fields = readable_fields(plain)
        except (CryptoError, ValueError):
            raise _EVIDENCE_UNAVAILABLE from None
        return EvidenceOut(campos=[EvidenceFieldOut(nome=n, valores=v) for n, v in fields])

    @app.post(
        "/v1/orgs/{org_id}/findings/{finding_id}/retest", status_code=status.HTTP_202_ACCEPTED
    )
    def retest_finding(
        org_id: OrgId, finding_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> ScanOut:
        """Re-testa um achado sem esperar pelo próximo scan (ADR 0038): um scan só ao nome
        do achado, com as regras de qualquer scan, ligado ao achado."""
        try:
            with org_transaction(_services(request), actor, org_id, Role.ANALYST) as conn:
                row = conn.execute(_FINDING_SUBJECT, (finding_id,)).fetchone()
                if row is None:
                    raise _NOT_FOUND
                if row["dstatus"] != "verified":
                    raise HTTPException(status.HTTP_409_CONFLICT, "domínio não verificado")
                hostnames = _retest_hostnames(row)
                job = _enqueue_scan(
                    conn,
                    request,
                    actor,
                    org_id,
                    uuid.UUID(str(row["domain_id"])),
                    hostnames,
                    finding_id,
                )
                audit(
                    conn, request, org_id, actor, "finding.retest", f"{finding_id} {hostnames[0]}"
                )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "já existe um scan ativo para este domínio"
            ) from None
        return ScanOut.model_validate(job)

    @app.post("/v1/orgs/{org_id}/findings/{finding_id}/decision", status_code=201)
    def decide_finding(
        org_id: OrgId,
        finding_id: uuid.UUID,
        body: DecisionIn,
        actor: ActorDep,
        request: Request,
    ) -> DecisionOut:
        """Risco aceite (com prazo) ou falso positivo, sempre com justificação. Só
        administradores: quem decide fica registado como aprovador (ADR 0045)."""
        today = datetime.datetime.now(datetime.UTC).date()
        expires: datetime.datetime | None = None
        if body.tipo == "risco_aceite":
            if body.expira_em is None:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, "o risco aceite precisa de prazo"
                )
            days = (body.expira_em - today).days
            if not 0 < days <= MAX_RISK_ACCEPTANCE_DAYS:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "o prazo tem de ser no futuro e no máximo a um ano",
                )
            expires = datetime.datetime.combine(body.expira_em, datetime.time(), datetime.UTC)
        elif body.expira_em is not None:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "o falso positivo não tem prazo"
            )
        try:
            with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
                found = conn.execute(
                    "SELECT status FROM perimetro.findings WHERE id = %s FOR UPDATE",
                    (finding_id,),
                ).fetchone()
                if found is None:
                    raise _NOT_FOUND
                if found["status"] not in ("aberto", "reaberto"):
                    raise HTTPException(
                        status.HTTP_409_CONFLICT, "só se decide sobre achados em aberto"
                    )
                row = conn.execute(
                    "INSERT INTO perimetro.finding_decisions "
                    "(org_id, finding_id, kind, justification, decided_by, expires_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s) RETURNING decided_at",
                    (org_id, finding_id, body.tipo, body.justificacao, actor.user_id, expires),
                ).fetchone()
                conn.execute(
                    "UPDATE perimetro.findings SET status = %s WHERE id = %s",
                    (body.tipo, finding_id),
                )
                audit(
                    conn,
                    request,
                    org_id,
                    actor,
                    f"finding.{body.tipo}",
                    f"{finding_id} até {body.expira_em or '-'}",
                )
        except psycopg.errors.UniqueViolation:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "o achado já tem uma decisão em vigor"
            ) from None
        decided = None if row is None else row["decided_at"]
        if not isinstance(decided, datetime.datetime):  # pragma: no cover - RETURNING
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
        return DecisionOut(
            tipo=body.tipo,
            justificacao=body.justificacao,
            decidido_por=actor.principal.email,
            decidido_em=decided,
            expira_em=expires,
        )

    @app.delete("/v1/orgs/{org_id}/findings/{finding_id}/decision", status_code=204)
    def revoke_decision(
        org_id: OrgId, finding_id: uuid.UUID, actor: ActorDep, request: Request
    ) -> Response:
        """Revoga a decisão em vigor: o achado volta a "aberto"."""
        with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
            ended = conn.execute(
                "UPDATE perimetro.finding_decisions SET ended_at = now(), "
                "ended_reason = 'revogada' WHERE finding_id = %s AND ended_at IS NULL "
                "RETURNING kind",
                (finding_id,),
            ).fetchone()
            if ended is None:
                raise _NOT_FOUND
            conn.execute(
                "UPDATE perimetro.findings SET status = 'aberto' WHERE id = %s AND status = %s",
                (finding_id, ended["kind"]),
            )
            audit(conn, request, org_id, actor, "finding.decisao_revogada", str(finding_id))
        return Response(status_code=204)

    @app.get("/v1/orgs/{org_id}/assets")
    def list_assets(org_id: OrgId, actor: ActorDep, request: Request) -> list[AssetOut]:
        """Nomes conhecidos (ativos e achados de domínio) com criticidade e dono."""
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(_ASSETS_LIST).fetchall()
        return [AssetOut.model_validate(r) for r in rows]

    @app.put("/v1/orgs/{org_id}/assets/context")
    def put_asset_context(
        org_id: OrgId, body: AssetContextIn, actor: ActorDep, request: Request
    ) -> AssetOut:
        """Criticidade e dono de um nome. Recalcula já a prioridade efetiva dos achados
        desse nome (ADR 0045)."""
        try:
            name = normalize_hostname(body.hostname)
        except InvalidDomainError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "nome inválido") from None
        owner = " ".join(body.dono.split())
        with org_transaction(_services(request), actor, org_id, Role.ADMIN) as conn:
            domains = conn.execute("SELECT name FROM perimetro.domains").fetchall()
            if not any(is_within_scope(name, str(d["name"])) for d in domains):
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, "nome fora dos domínios da organização"
                )
            conn.execute(
                "INSERT INTO perimetro.asset_context "
                "(org_id, hostname, criticality, owner, updated_by) VALUES (%s, %s, %s, %s, %s) "
                "ON CONFLICT (org_id, hostname) DO UPDATE SET criticality = EXCLUDED.criticality, "
                "owner = EXCLUDED.owner, updated_by = EXCLUDED.updated_by, updated_at = now()",
                (org_id, name, body.criticidade, owner, actor.user_id),
            )
            conn.execute(_RECOMPUTE_TIERS, (name,))
            audit(
                conn,
                request,
                org_id,
                actor,
                "asset.contexto",
                f"{name} {body.criticidade}",
            )
            row = conn.execute(_ASSET_ONE, (name,)).fetchone()
        if row is None:  # pragma: no cover - acabou de ser gravado
            raise _NOT_FOUND
        return AssetOut.model_validate(row)

    @app.get("/v1/orgs/{org_id}/compliance")
    def compliance_summary(org_id: OrgId, actor: ActorDep, request: Request) -> list[ControlOut]:
        """Achados em aberto agrupados pelos controlos da ISO 27001:2022 e pelas medidas
        do NIS2 que põem em causa (ADR 0037). Não é uma declaração de conformidade."""
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            rows = conn.execute(
                "SELECT cve, rule, kev_version IS NOT NULL AS kev, tier FROM perimetro.findings "
                "WHERE status IN ('aberto', 'reaberto') LIMIT 10000"
            ).fetchall()
        found = [
            (
                None if r["cve"] is None else str(r["cve"]),
                None if r["rule"] is None else str(r["rule"]),
                bool(r["kev"]),
                str(r["tier"]),
            )
            for r in rows
        ]
        return [
            ControlOut(
                referencial=s.framework,
                controlo=s.control,
                titulo=s.title,
                achados_abertos=s.open_findings,
                pior_prioridade=s.worst_tier,
            )
            for s in summarize(found)
        ]

    @app.get("/v1/orgs/{org_id}/findings.csv", response_class=CsvResponse)
    def export_csv(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            export = load_export(conn, MAX_EXPORT_ROWS)
            audit(conn, request, org_id, actor, "export.csv", f"{len(export.rows)} achados")
        return _download(render_csv(export), "text/csv; charset=utf-8", export, "csv")

    @app.get("/v1/orgs/{org_id}/report.pdf", response_class=PdfResponse)
    def export_pdf(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            export = load_export(conn, MAX_PDF_ROWS)
            audit(conn, request, org_id, actor, "export.pdf", f"{len(export.rows)} achados")
        return _download(render_pdf(export), "application/pdf", export, "pdf")

    @app.get("/v1/orgs/{org_id}/report-superficie.pdf", response_class=PdfResponse)
    def export_surface(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            report = load_surface(conn)
            audit(conn, request, org_id, actor, "export.superficie", f"{len(report.rows)} linhas")
        name = f"perimetro-superficie-{report.generated_at.strftime('%Y%m%d')}.pdf"
        return Response(
            content=render_surface(report),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/v1/orgs/{org_id}/report-executivo.pdf", response_class=PdfResponse)
    def export_executive(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            report = load_executive(conn)
            audit(
                conn,
                request,
                org_id,
                actor,
                "export.executivo",
                f"{len(report.open_findings)} em aberto",
            )
        name = f"perimetro-executivo-{report.generated_at.strftime('%Y%m%d')}.pdf"
        return Response(
            content=render_executive(report),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    _json_errors_in_openapi(app)
    return app


def _json_errors_in_openapi(app: FastAPI) -> None:
    """Nas rotas CSV/PDF o FastAPI documenta os erros com o tipo do ficheiro; os erros
    são sempre JSON. Corrige o documento gerado (usado pelo fuzzing e pelo ZAP)."""
    original = app.openapi

    def openapi() -> dict[str, Any]:
        doc = original()
        for item in doc.get("paths", {}).values():
            for operation in item.values():
                for code, response in operation.get("responses", {}).items():
                    content = response.get("content", {})
                    if code.startswith("2") or "application/json" in content:
                        continue
                    for media in ("text/csv", "application/pdf"):
                        if media in content:
                            content["application/json"] = content.pop(media)
        return doc

    app.openapi = openapi  # type: ignore[method-assign]


def _download(body: bytes, media_type: str, export: Export, extension: str) -> Response:
    # Nome fixo, só com a data: nenhum dado do tenant entra no cabeçalho.
    name = f"perimetro-{export.generated_at.strftime('%Y%m%d')}.{extension}"
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
