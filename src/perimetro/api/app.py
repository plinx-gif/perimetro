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
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from typing import Annotated, Any, Literal

import psycopg
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from perimetro.api.auth import AuthError, Principal, TokenVerifier
from perimetro.core.domain import is_within_scope, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.core.limits import MAX_SCANS_PER_DAY
from perimetro.core.sealed import seal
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
from perimetro.reports.csv_export import render_csv
from perimetro.reports.data import MAX_EXPORT_ROWS, Export, load_export
from perimetro.reports.executive import load_executive, render_executive
from perimetro.reports.pdf import MAX_PDF_ROWS, render_pdf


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


@dataclass(frozen=True, slots=True)
class Actor:
    principal: Principal
    user_id: uuid.UUID


# --- Modelos de entrada e saída: campos extra são rejeitados -----------------------


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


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


class FindingOut(StrictModel):
    id: uuid.UUID
    cve: str | None
    rule: str | None
    tier: str
    score: float
    confidence: str
    status: str


class ChangeOut(StrictModel):
    kind: str  # novo | corrigido | reaberto
    finding_id: uuid.UUID
    cve: str | None
    rule: str | None
    tier: str
    hostname: str
    port: int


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
    app = FastAPI(title="Perímetro", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.services = services

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[..., Any]) -> Any:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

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
                recent = conn.execute(
                    "SELECT count(*) AS n FROM perimetro.scan_jobs "
                    "WHERE created_at > now() - interval '24 hours'"
                ).fetchone()
                if recent is not None and int(str(recent["n"])) >= MAX_SCANS_PER_DAY:
                    raise HTTPException(
                        status.HTTP_429_TOO_MANY_REQUESTS, "limite diário de scans atingido"
                    )
                row = conn.execute(
                    "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, hostnames) "
                    "VALUES (%s, %s, %s, %s) RETURNING id, domain_id, status, reason, hostnames",
                    (org_id, body.domain_id, actor.user_id, hostnames),
                ).fetchone()
                audit(conn, request, org_id, actor, "scan.create", str(domain["name"]))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "já existe um scan ativo para este domínio"
            ) from None
        if row is None:
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "erro interno")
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
                "SELECT id, domain_id, status, reason, hostnames FROM perimetro.scan_jobs "
                "ORDER BY created_at DESC LIMIT 100"
            ).fetchall()
        return [ScanOut.model_validate(r) for r in rows]

    @app.get("/v1/orgs/{org_id}/scans/{scan_id}")
    def get_scan(org_id: OrgId, scan_id: uuid.UUID, actor: ActorDep, request: Request) -> ScanOut:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            row = conn.execute(
                "SELECT id, domain_id, status, reason, hostnames FROM perimetro.scan_jobs "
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
                "SELECT e.kind, f.id AS finding_id, f.cve, f.rule, f.tier, a.hostname, s.port "
                "FROM perimetro.finding_events e "
                "JOIN perimetro.findings f ON f.org_id = e.org_id AND f.id = e.finding_id "
                "JOIN perimetro.services s ON s.org_id = f.org_id AND s.id = f.service_id "
                "JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id "
                "WHERE e.job_id = %s ORDER BY f.tier, f.score DESC, a.hostname, s.port LIMIT %s",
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
                "SELECT id, cve, rule, tier, score, confidence, status FROM perimetro.findings "
                "ORDER BY tier, score DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [FindingOut.model_validate(r) for r in rows]

    @app.get("/v1/orgs/{org_id}/findings.csv")
    def export_csv(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            export = load_export(conn, MAX_EXPORT_ROWS)
            audit(conn, request, org_id, actor, "export.csv", f"{len(export.rows)} achados")
        return _download(render_csv(export), "text/csv; charset=utf-8", export, "csv")

    @app.get("/v1/orgs/{org_id}/report.pdf")
    def export_pdf(org_id: OrgId, actor: ActorDep, request: Request) -> Response:
        with org_transaction(_services(request), actor, org_id, Role.VIEWER) as conn:
            export = load_export(conn, MAX_PDF_ROWS)
            audit(conn, request, org_id, actor, "export.pdf", f"{len(export.rows)} achados")
        return _download(render_pdf(export), "application/pdf", export, "pdf")

    @app.get("/v1/orgs/{org_id}/report-executivo.pdf")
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

    return app


def _download(body: bytes, media_type: str, export: Export, extension: str) -> Response:
    # Nome fixo, só com a data: nenhum dado do tenant entra no cabeçalho.
    name = f"perimetro-{export.generated_at.strftime('%Y%m%d')}.{extension}"
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
