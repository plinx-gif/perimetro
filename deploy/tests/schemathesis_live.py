"""Schemathesis contra a API viva do laboratório, autenticado e entre organizações.

O tests/test_api_fuzz.py faz o mesmo em processo (TestClient). Aqui os pedidos vão por
HTTP à API real, com a BD real (RLS, papéis, migrações), tokens do IdP do laboratório e
os ids reais criados pelo seed_lab.py (organização, domínio, scan, achado, canal).

  python3 -m pytest -p no:cacheprovider deploy/tests/schemathesis_live.py

Três propriedades, para cada operação do OpenAPI:
- admin da Lab A nos recursos da Lab A: nunca 5xx, resposta conforme o esquema e
  cabeçalhos de segurança presentes;
- admin da Lab B nos recursos da Lab A, e admin da Lab A nos da Lab B: nunca 2xx;
- sem credenciais ou com um token sem MFA: 401 em todas as rotas /v1.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, cast

import schemathesis
from hypothesis import HealthCheck, settings
from schemathesis.checks import not_a_server_error
from schemathesis.specs.openapi.checks import (
    content_type_conformance,
    response_headers_conformance,
    response_schema_conformance,
)

from perimetro.api.app import Services, create_app

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_support import LAB, token

API = "http://127.0.0.1:8000"
IDS: dict[str, str] = json.loads((LAB / "ataques.json").read_text())
EXAMPLES = int(os.environ.get("PERIMETRO_FUZZ_EXAMPLES", "25"))
_DOC = create_app(cast(Any, Services)(db=None, verifier=None, txt_lookup=None)).openapi()
schema = schemathesis.openapi.from_dict(_DOC)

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
OWN = {k: IDS[k] for k in ("org_id", "domain_id", "scan_id", "finding_id", "channel_id")}
FOREIGN = {"org_id": IDS["other_org_id"], "domain_id": IDS["other_domain_id"]}
EXP = int(time.time()) + 3600
TOKENS = {sub: token(sub, exp=EXP) for sub in ("admin-a", "admin-b")}
NO_MFA = token("admin-a", mfa=False, exp=EXP)

FUZZ = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=list(HealthCheck),
    database=None,
)


def _aim(case: Any, ids: dict[str, str]) -> None:
    params = case.path_parameters or {}
    for name in list(params):
        if name in ids:
            params[name] = ids[name]


def _call(case: Any, bearer: str | None) -> Any:
    headers = dict(case.headers or {})
    headers.pop("Authorization", None)
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    case.headers = headers
    return case.call(base_url=API, timeout=30)


def _declared(case: Any) -> bool:
    return bool(case.method.upper() == case.operation.method.upper())


@schema.parametrize()
@FUZZ
def test_owner_never_gets_5xx_and_responses_match_schema(case: Any) -> None:
    _aim(case, OWN)
    response = _call(case, TOKENS["admin-a"])
    if not _declared(case):
        assert response.status_code in (401, 405), case.as_curl_command()
        return
    case.validate_response(response, checks=CHECKS)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == [value], (name, case.as_curl_command())


@schema.parametrize()
@FUZZ
def test_other_org_never_gets_2xx(case: Any) -> None:
    if case.path in {"/healthz", "/v1/me"}:
        return
    _aim(case, OWN)
    response = _call(case, TOKENS["admin-b"])
    assert not 200 <= response.status_code < 300, case.as_curl_command()
    assert response.status_code < 500, case.as_curl_command()
    _aim(case, FOREIGN)
    response = _call(case, TOKENS["admin-a"])
    assert not 200 <= response.status_code < 300, case.as_curl_command()
    assert response.status_code < 500, case.as_curl_command()


@schema.parametrize()
@FUZZ
def test_no_credentials_or_no_mfa_is_401(case: Any) -> None:
    if not case.path.startswith("/v1"):
        return
    _aim(case, OWN)
    for bearer in (None, NO_MFA):
        response = _call(case, bearer)
        expected = (401, 405) if not _declared(case) else (401,)
        assert response.status_code in expected, case.as_curl_command()
