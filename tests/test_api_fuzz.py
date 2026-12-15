"""Fuzzing da API a partir do OpenAPI gerado pelo código (Schemathesis + Hypothesis).

Cada operação recebe pedidos gerados a partir do esquema, válidos e inválidos, e é
chamada três vezes, contra PostgreSQL real:

- como administrador da organização dona do recurso: nunca 5xx, a resposta tem de
  cumprir o esquema declarado e os cabeçalhos de segurança têm de estar presentes;
- sem credenciais: 401 em todas as rotas /v1, antes de qualquer validação do pedido;
- como administrador de outra organização: nunca 2xx; só 404 (não revela se existe)
  ou 422 (pedido mal formado, recusado antes de chegar à base de dados).

O documento OpenAPI não é servido pela API (openapi_url=None); é gerado aqui a partir
da mesma aplicação.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from typing import Any, cast

import pytest
import schemathesis
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, settings
from schemathesis.checks import not_a_server_error
from schemathesis.specs.openapi.checks import (
    content_type_conformance,
    response_headers_conformance,
    response_schema_conformance,
)

from perimetro.api.app import Services, create_app
from perimetro.db.admin import add_member, create_organization
from perimetro.db.session import Database

from .conftest import DbEnv
from .test_api import ISSUER, MASTER, FakeTxt, _auth, verifier

_DOC = create_app(cast(Any, Services)(db=None, verifier=None, txt_lookup=None)).openapi()
schema = schemathesis.openapi.from_dict(_DOC)

# 30 exemplos por operação e por modo; o CI pode subir com PERIMETRO_FUZZ_EXAMPLES.
EXAMPLES = int(os.environ.get("PERIMETRO_FUZZ_EXAMPLES", "30"))
CHECKS = [
    not_a_server_error,
    response_schema_conformance,
    content_type_conformance,
    response_headers_conformance,
]
SECURITY_HEADERS = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


class FuzzWorld:
    def __init__(self, app: FastAPI, org: uuid.UUID, domain: uuid.UUID) -> None:
        self.app = app
        self.org = org
        self.domain = domain


@pytest.fixture(scope="module")
def fuzz(db_env: DbEnv) -> Iterator[FuzzWorld]:
    db = Database(db_env.app_dsn, max_size=4)
    db.open()
    owner = db.resolve_user(ISSUER, "fuzz_admin", None)
    other = db.resolve_user(ISSUER, "fuzz_outsider", None)
    viewer = db.resolve_user(ISSUER, "fuzz_viewer", None)
    org = create_organization(db, MASTER, "Fuzz A", owner)
    create_organization(db, MASTER, "Fuzz B", other)
    add_member(db, org, viewer, "viewer")
    app = create_app(
        Services(
            db=db,
            verifier=verifier(),
            txt_lookup=FakeTxt(),
            alert_public_key=X25519PrivateKey.generate().public_key(),
        )
    )
    with TestClient(app) as client:
        r = client.post(
            f"/v1/orgs/{org}/domains", json={"name": "fuzz.example.pt"}, headers=_auth("fuzz_admin")
        )
        assert r.status_code == 201, r.text
        domain = uuid.UUID(r.json()["id"])
    yield FuzzWorld(app, org, domain)
    db.close()


def _aim(case: Any, world: FuzzWorld) -> None:
    """Aponta os identificadores de caminho para recursos reais da organização A, para
    que o fuzzing passe da autorização e chegue à lógica e às consultas."""
    params = case.path_parameters or {}
    if "org_id" in params:
        params["org_id"] = str(world.org)
    if "domain_id" in params:
        params["domain_id"] = str(world.domain)


def _call(case: Any, world: FuzzWorld, sub: str | None) -> Any:
    headers = dict(case.headers or {})
    headers.pop("Authorization", None)
    if sub is not None:
        headers.update(_auth(sub))
    case.headers = headers
    return case.call(app=world.app)


FUZZ = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
    database=None,
)


@schema.parametrize()
@FUZZ
def test_owner_never_gets_5xx_and_responses_match_schema(case: Any, fuzz: FuzzWorld) -> None:
    _aim(case, fuzz)
    response = _call(case, fuzz, "fuzz_admin")
    case.validate_response(response, checks=CHECKS)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == [value], (name, case.as_curl_command())


def _declared(case: Any) -> bool:
    """O Schemathesis também envia métodos não declarados (TRACE, etc.): esses têm de
    acabar em 405 antes de qualquer lógica."""
    return bool(case.method.upper() == case.operation.method.upper())


def _check_undeclared(case: Any, response: Any) -> bool:
    if _declared(case):
        return False
    assert response.status_code == 405, (response.status_code, case.as_curl_command())
    return True


@schema.parametrize()
@FUZZ
def test_viewer_cannot_change_anything(case: Any, fuzz: FuzzWorld) -> None:
    _aim(case, fuzz)
    response = _call(case, fuzz, "fuzz_viewer")
    case.validate_response(response, checks=[not_a_server_error])
    if _check_undeclared(case, response):
        return
    if case.method.upper() != "GET":
        # 403 (papel insuficiente), 400 ou 422 (pedido mal formado); nunca uma alteração.
        assert response.status_code in {400, 403, 422}, (
            response.status_code,
            case.as_curl_command(),
        )


@schema.parametrize()
@FUZZ
def test_without_session_everything_is_401(case: Any, fuzz: FuzzWorld) -> None:
    _aim(case, fuzz)
    response = _call(case, fuzz, None)
    case.validate_response(response, checks=[not_a_server_error])
    if _check_undeclared(case, response):
        return
    if case.path.startswith("/v1/"):
        assert response.status_code == 401, (response.status_code, case.as_curl_command())


@schema.parametrize()
@FUZZ
def test_other_organisation_never_sees_or_changes_anything(case: Any, fuzz: FuzzWorld) -> None:
    _aim(case, fuzz)
    response = _call(case, fuzz, "fuzz_outsider")
    case.validate_response(response, checks=[not_a_server_error])
    if _check_undeclared(case, response):
        return
    if "{org_id}" in case.path:
        # 404 não revela se a organização existe; 400/422 recusam o pedido antes da BD.
        assert response.status_code in {400, 404, 422}, (
            response.status_code,
            case.as_curl_command(),
        )
