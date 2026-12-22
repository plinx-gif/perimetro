"""Instalação rápida e IdP incluído (ADR 0044): realm gerado e validação do instalador.

O realm é a parte com consequências de segurança: um erro aqui abriria login sem MFA,
registo de contas ou redirecionamentos para fora. O teste com o Keycloak real está em
deploy/tests/idp_incluido.sh (CI, job "IdP incluído").
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "deploy" / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


idp_realm = _load("idp_realm")
BASH = shutil.which("bash") or "/bin/bash"


def _bash(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
        [BASH, *args], capture_output=True, text=True, check=check, env=dict(os.environ)
    )


SECRET = "segredo-do-cliente-com-tamanho-suficiente"


def _realm() -> dict:
    return idp_realm.build_realm(
        "perimetro.empresa.pt",
        SECRET,
        "ti@empresa.pt",
        "4e998b40-cc10-46b2-a1be-6ba59c8f18ed",
        "temp",
    )


def test_realm_requires_password_and_otp_for_everyone() -> None:
    realm = _realm()
    flows = {f["alias"]: f for f in realm["authenticationFlows"]}
    assert realm["browserFlow"] == "browser-mfa"
    forms = {e["authenticator"]: e for e in flows["browser-mfa-forms"]["authenticationExecutions"]}
    assert forms["auth-username-password-form"]["requirement"] == "REQUIRED"
    # REQUIRED e não CONDITIONAL: um utilizador sem OTP não entra só com a palavra-passe.
    assert forms["auth-otp-form"]["requirement"] == "REQUIRED"
    refs = {
        c["alias"]: c["config"]["default.reference.value"] for c in realm["authenticatorConfig"]
    }
    assert refs[forms["auth-otp-form"]["authenticatorConfig"]] == "mfa"  # o amr que a API exige


def test_realm_closes_the_usual_doors() -> None:
    realm = _realm()
    assert realm["sslRequired"] == "all"
    assert realm["registrationAllowed"] is False
    assert realm["resetPasswordAllowed"] is False  # sem email configurado, não há reset
    assert realm["bruteForceProtected"] is True
    assert "length(12)" in realm["passwordPolicy"]
    assert realm["revokeRefreshToken"] is True and realm["refreshTokenMaxReuse"] == 0


def test_management_client_only_manages_users() -> None:
    """novo_utilizador.sh: credenciais de cliente, sem login de pessoas, e um papel que só
    gere utilizadores (nunca realm-admin nem manage-realm)."""
    realm = idp_realm.build_realm(
        "perimetro.empresa.pt", SECRET, "ti@empresa.pt", "id", "temp", "segredo-gestao"
    )
    gestao = next(c for c in realm["clients"] if c["clientId"] == "perimetro-gestao")
    assert gestao["enabled"] and gestao["serviceAccountsEnabled"]
    assert not gestao["standardFlowEnabled"] and not gestao["directAccessGrantsEnabled"]
    assert gestao["redirectUris"] == []
    # Sem este âmbito, o Keycloak 26.8.2+ responde 401 na API de administração.
    assert "kc-admin-api" in gestao["defaultClientScopes"]
    (role,) = realm["roles"]["realm"]
    assert role["composites"] == {"client": {"realm-management": ["manage-users", "view-users"]}}
    account = next(u for u in realm["users"] if u.get("serviceAccountClientId"))
    assert account["realmRoles"] == [role["name"]]
    # Sem segredo (build_realm sem o 6.º argumento), o cliente fica desligado.
    assert not next(c for c in _realm()["clients"] if c["clientId"] == "perimetro-gestao")[
        "enabled"
    ]


def test_idp_healthcheck_asks_the_path_keycloak_serves() -> None:
    """O instalador espera por esta sonda (up --wait): com o caminho errado, nunca acaba."""
    start = (ROOT / "deploy/idp/start.sh").read_text()
    prefix = re.search(r"--http-management-relative-path=(\S+)", start)
    assert prefix is not None
    path = prefix[1].rstrip("/") + "/health/ready"
    for name in ("deploy/compose.idp.yaml", "deploy/lab/compose.keycloak.yaml"):
        probe = re.search(r"CMD-SHELL.*127\.0\.0\.1/9000.*", (ROOT / name).read_text())
        assert probe is not None, name
        assert "' 200 '" in probe[0], f"{name}: a sonda tem de ver o código HTTP"
        if name == "deploy/compose.idp.yaml":
            assert f"GET {path} HTTP" in probe[0]


def test_client_is_confidential_with_pkce_and_exact_redirect() -> None:
    client = next(c for c in _realm()["clients"] if c["clientId"] == "perimetro-painel")
    assert client["publicClient"] is False and client["secret"] == SECRET
    assert client["standardFlowEnabled"] is True
    assert not client["implicitFlowEnabled"] and not client["directAccessGrantsEnabled"]
    assert not client["serviceAccountsEnabled"]
    assert client["redirectUris"] == ["https://perimetro.empresa.pt/auth/callback"]
    assert client["webOrigins"] == []
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    mappers = {m["protocolMapper"]: m["config"] for m in client["protocolMappers"]}
    assert mappers["oidc-audience-mapper"]["included.custom.audience"] == "perimetro-api"
    assert "oidc-amr-mapper" in mappers


def test_first_user_must_change_password_and_set_up_otp() -> None:
    user = _realm()["users"][0]
    assert set(user["requiredActions"]) == {"UPDATE_PASSWORD", "CONFIGURE_TOTP"}
    assert user["credentials"] == [{"type": "password", "value": "temp", "temporary": True}]


@pytest.mark.parametrize(
    ("site", "email"),
    [
        ("https://perimetro.empresa.pt", "a@b.pt"),
        ("perimetro.empresa.pt:8443", "a@b.pt"),
        ("PERIMETRO.empresa.pt", "a@b.pt"),
        ("perimetro.empresa.pt", "sem-arroba"),
        ("perimetro.empresa.pt", 'a"@b.pt'),
    ],
)
def test_realm_rejects_bad_site_or_email(site: str, email: str) -> None:
    with pytest.raises(ValueError):
        idp_realm.build_realm(site, SECRET, email, "id", "temp")


def test_secrets_are_written_once_with_tight_modes(tmp_path: Path) -> None:
    (tmp_path / "oidc_client_secret.txt").write_text(SECRET)
    idp_realm.main(tmp_path, "perimetro.empresa.pt", "TI@Empresa.pt")
    realm_file = tmp_path / "idp" / "realm-perimetro.json"
    first = realm_file.read_bytes()
    realm = json.loads(first)
    assert realm["users"][0]["username"] == "ti@empresa.pt"
    assert realm["users"][0]["id"] == (tmp_path / "idp" / "admin_id.txt").read_text()
    temp = (tmp_path / "idp" / "admin_temp.txt").read_text()
    assert realm["users"][0]["credentials"][0]["value"] == temp and len(temp) >= 20
    for path in (
        tmp_path / "idp" / "admin_temp.txt",
        tmp_path / "idp" / "gestao_secret.txt",
        tmp_path / "idp_db.txt",
    ):
        assert path.stat().st_mode & 0o007 == 0, f"{path.name} legível por todos"
    idp_realm.main(tmp_path, "perimetro.empresa.pt", "outro@empresa.pt")
    assert realm_file.read_bytes() == first  # não reescreve


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--site", "perimetro.empresa.pt"],
        ["--site", "https://x.pt", "--email", "a@b.pt"],
        ["--site", "perimetro.empresa.pt", "--email", "a@b.pt", "--idp-externo"],
        [
            "--site",
            "perimetro.empresa.pt",
            "--email",
            "a@b.pt",
            "--idp-externo",
            "--issuer",
            "http://idp",
            "--admin-sub",
            "x",
        ],
        ["--desconhecida"],
    ],
)
def test_installer_validates_arguments_before_touching_the_host(args: list[str]) -> None:
    result = _bash(str(ROOT / "deploy" / "scripts" / "instalar.sh"), *args, check=False)
    assert result.returncode == 2, result.stderr
    assert "verificar o anfitrião" not in result.stdout


def test_installer_scripts_parse() -> None:
    for script in (
        "deploy/scripts/instalar.sh",
        "deploy/scripts/host_prereqs.sh",
        "deploy/tests/idp_incluido.sh",
        "deploy/idp/start.sh",
        "deploy/idp/criar_utilizador.sh",
        "deploy/scripts/novo_utilizador.sh",
    ):
        _bash("-n", str(ROOT / script))
