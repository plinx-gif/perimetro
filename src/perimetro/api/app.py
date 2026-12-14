"""API HTTP do Perímetro (FastAPI).

Autorização por organização, com três papéis:

* ``viewer``: leitura;
* ``analyst``: leitura e, nas fases seguintes, pedidos de scan e estado de achados;
* ``admin``: tudo o anterior e gestão de domínios e membros.

Um utilizador que não é membro da organização recebe 404 (não revela se a organização
existe); um membro sem o papel exigido recebe 403. A consulta do papel e os dados são
lidos na mesma transação com o contexto RLS da organização, por isso um erro de
autorização na aplicação continua limitado pela RLS.
"""

from __future__ import annotations

import ipaddress
import logging
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from typing import Annotated, Any

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from perimetro.api.auth import AuthError, Principal, TokenVerifier
from perimetro.core.errors import InvalidDomainError
from perimetro.core.verification import (
    TxtLookup,
    VerificationChallenge,
    VerificationStatus,
    check_challenge,
    new_challenge,
)
from perimetro.db.session import Conn, Database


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


def create_app(services: Services) -> FastAPI:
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

    return app
