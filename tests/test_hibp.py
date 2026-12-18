"""Contas em fugas de dados pelo Have I Been Pwned (fase 5, passo 5.3, ADR 0040)."""

from __future__ import annotations

import json
import ssl
import uuid
from collections.abc import Iterator
from datetime import date
from typing import Any

import httpx
import psycopg
import pytest

from perimetro.core.errors import FeedValidationError
from perimetro.db.admin import create_organization
from perimetro.db.session import Database
from perimetro.intel import hibp
from perimetro.intel.fetch import fetch
from perimetro.intel.service import check_leaks, hibp_domain_url, hibp_endpoint

from .conftest import DbEnv
from .test_api import ISSUER, MASTER

TODAY = date(2026, 12, 17)


def _catalog(*items: tuple[str, str, list[str]]) -> bytes:
    return json.dumps(
        [{"Name": n, "Title": n.title(), "BreachDate": d, "DataClasses": c} for n, d, c in items]
    ).encode()


CATALOG = _catalog(
    ("Recente", "2026-06-01", ["Email addresses", "Passwords"]),
    ("Antiga", "2019-01-01", ["Email addresses", "Passwords"]),
    ("SoEmails", "2026-10-01", ["Email addresses", "Names"]),
)


# --- Parsers e avaliação ------------------------------------------------------------


def test_catalog_and_domain_parsing() -> None:
    catalog = hibp.parse_breaches(CATALOG)
    assert catalog["Recente"].passwords and not catalog["SoEmails"].passwords
    assert catalog["Antiga"].when == date(2019, 1, 1)
    assert hibp.parse_domain(b"") == {} and hibp.parse_domain(b"  ") == {}
    assert hibp.parse_domain(b'{"ana": ["Recente", "Antiga"]}') == {"ana": ("Recente", "Antiga")}


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b"{}",
        b"nao json",
        b"[" * 100_000,
        json.dumps([{"Name": "x", "BreachDate": "ontem", "DataClasses": []}]).encode(),
        json.dumps([{"Name": "<script>", "BreachDate": "2020-01-01", "DataClasses": []}]).encode(),
        json.dumps([{"Name": "x", "BreachDate": "2020-02-30", "DataClasses": []}]).encode(),
        json.dumps(
            [{"Name": "x", "BreachDate": "2020-01-01", "DataClasses": "Passwords"}]
        ).encode(),
    ],
)
def test_bad_catalogs_are_refused(raw: bytes) -> None:
    with pytest.raises(FeedValidationError):
        hibp.parse_breaches(raw)


@pytest.mark.parametrize(
    "raw", [b"[]", b'{"ana": "Recente"}', b'{"ana": ["../x"]}', b'{"ana": [1]}', b"{" * 100_000]
)
def test_bad_domain_answers_are_refused(raw: bytes) -> None:
    with pytest.raises(FeedValidationError):
        hibp.parse_domain(raw)


def test_tiers_follow_passwords_and_age() -> None:
    catalog = hibp.parse_breaches(CATALOG)
    leak = hibp.assess({"ana": ("Recente",), "rui": ("Antiga", "Recente")}, catalog, TODAY)
    assert leak is not None and leak.tier == "P2" and leak.accounts == 2
    assert [(b.name, n) for b, n in leak.breaches] == [("Recente", 2), ("Antiga", 1)]
    old = hibp.assess({"ana": ("Antiga",)}, catalog, TODAY)
    assert old is not None and old.tier == "P3"
    emails = hibp.assess({"ana": ("SoEmails",)}, catalog, TODAY)
    assert emails is not None and emails.tier == "P4"
    assert hibp.assess({}, catalog, TODAY) is None
    unknown = hibp.assess({"ana": ("Desconhecida",)}, catalog, TODAY)
    assert unknown is not None and unknown.tier == "P4" and unknown.breaches == ()


def test_rationale_never_carries_the_accounts() -> None:
    catalog = hibp.parse_breaches(CATALOG)
    leak = hibp.assess({"administrador": ("Recente",)}, catalog, TODAY)
    assert leak is not None
    text = " ".join(hibp.rationale("exemplo.pt", leak))
    assert "administrador" not in text and "@" not in text
    assert "1 conta de exemplo.pt" in text and "Recente (2026-06-01, com palavras-passe)" in text


def test_domain_url_is_quoted() -> None:
    assert (
        hibp_domain_url("exemplo.pt")
        == "https://haveibeenpwned.com/api/v3/breacheddomain/exemplo.pt"
    )
    assert "/" not in hibp_domain_url("a/b.pt").rsplit("breacheddomain/", 1)[1]


def test_fetch_sends_the_key_and_treats_404_as_no_data() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(404 if "vazio" in request.url.path else 403)

    kw: dict[str, Any] = {
        "tls": ssl.create_default_context(),
        "resolve": lambda _n: ["81.92.200.10"],
        "transport": httpx.MockTransport(handler),
        "headers": {"hibp-api-key": "chave-de-teste"},
    }
    assert fetch(hibp_domain_url("vazio.pt"), missing_ok=True, **kw) == b""
    with pytest.raises(FeedValidationError) as err:
        fetch(hibp_domain_url("outro.pt"), missing_ok=True, **kw)
    assert "chave-de-teste" not in str(err.value) and "403" in str(err.value)
    assert all(r.headers["hibp-api-key"] == "chave-de-teste" for r in seen)
    assert seen[0].headers["host"] == "haveibeenpwned.com"


# --- Com a BD real --------------------------------------------------------------------


@pytest.fixture(scope="module")
def dbs(db_env: DbEnv) -> Iterator[tuple[Database, Database]]:
    app = Database(db_env.app_dsn, max_size=2)
    intel = Database(db_env.intel_dsn, max_size=2)
    app.open()
    intel.open()
    yield app, intel
    intel.close()
    app.close()


def _org(app: Database, name: str, domains: dict[str, str]) -> uuid.UUID:
    admin = app.resolve_user(ISSUER, f"hibp-{name}", None)
    org = create_organization(app, MASTER, name, admin)
    with app.tenant(org) as conn:
        for domain, status in domains.items():
            conn.execute(
                "INSERT INTO perimetro.domains (org_id, name, token, status) VALUES (%s, %s, %s, %s)",
                (org, domain, "t" * 32, status),
            )
    return org


def _leaks(app: Database, org: uuid.UUID) -> list[dict[str, Any]]:
    with app.tenant(org) as conn:
        return list(
            conn.execute(
                "SELECT f.rule, f.tier, f.status, f.source_tool, f.rationale, d.name "
                "FROM perimetro.findings f JOIN perimetro.domains d ON d.id = f.domain_id "
                "WHERE f.source_tool = 'hibp' ORDER BY d.name"
            ).fetchall()
        )


def test_check_leaks_per_verified_domain_and_tenant(dbs: tuple[Database, Database]) -> None:
    app, intel = dbs
    a = _org(app, "Fugas A", {"fugas-a.pt": "verified", "pendente-a.pt": "pending"})
    b = _org(app, "Fugas B", {"fugas-b.pt": "verified", "falha-b.pt": "verified"})
    asked: list[str] = []
    answers = {
        "fugas-a.pt": b'{"ana": ["Recente"], "rui": ["Antiga"]}',
        "fugas-b.pt": b'{"eva": ["SoEmails"]}',
    }

    def get(name: str) -> bytes:
        asked.append(name)
        if name == "falha-b.pt":
            raise FeedValidationError("a origem do feed respondeu 403")
        return answers.get(name, b"")

    assert check_leaks(intel, get, CATALOG, TODAY) >= 2
    assert "pendente-a.pt" not in asked  # só domínios verificados
    assert "falha-b.pt" in asked  # um domínio que falha não pára os outros
    (leak_a,) = _leaks(app, a)
    assert (leak_a["name"], leak_a["tier"], leak_a["status"]) == ("fugas-a.pt", "P2", "aberto")
    assert leak_a["rule"] == "fuga-credenciais" and "ana" not in json.dumps(leak_a["rationale"])
    (leak_b,) = _leaks(app, b)
    assert leak_b["name"] == "fugas-b.pt" and leak_b["tier"] == "P4"
    # Segunda consulta: o mesmo achado é atualizado, não duplicado.
    answers["fugas-b.pt"] = b'{"eva": ["SoEmails", "Recente"]}'
    check_leaks(intel, get, CATALOG, TODAY)
    assert [x["tier"] for x in _leaks(app, b)] == ["P2"]
    assert len(_leaks(app, a)) == 1
    with app.tenant(a) as conn:
        audit = conn.execute(
            "SELECT count(*) AS n FROM perimetro.audit_log WHERE action = 'intel.fugas'"
        ).fetchone()
    assert audit is not None and audit["n"] == 2


def test_owner_still_sees_no_domains_outside_the_function(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.owner_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM perimetro.domains").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM perimetro.alert_channels").fetchone() == (0,)


def test_app_cannot_list_domains_across_tenants(db_env: DbEnv) -> None:
    with (
        psycopg.connect(db_env.app_dsn) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute("SELECT * FROM perimetro.hibp_domains()")


def test_lab_endpoint_only_with_allow_lab() -> None:
    """O simulador do laboratório só substitui a API oficial com PERIMETRO_ALLOW_LAB=1:
    uma variável esquecida em produção não desvia a chave do HIBP para outro sítio."""
    lab = {
        "PERIMETRO_LAB_HIBP_API": "https://hibp.lab.invalid/api/v3/",
        "PERIMETRO_LAB_HIBP_NETWORKS": "172.31.248.60/32",
    }
    prod = hibp_endpoint(lab, ssl.create_default_context())
    assert prod.api == "https://haveibeenpwned.com/api/v3"
    assert prod.lab_networks == ()
    on = hibp_endpoint({**lab, "PERIMETRO_ALLOW_LAB": "1"}, ssl.create_default_context())
    assert on.api == "https://hibp.lab.invalid/api/v3"
    assert [str(n) for n in on.lab_networks] == ["172.31.248.60/32"]
    assert hibp_domain_url("exemplo.pt", on.api).startswith("https://hibp.lab.invalid/")
