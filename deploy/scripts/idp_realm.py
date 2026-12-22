#!/usr/bin/env python3
"""Segredos e realm do IdP incluído (ADR 0044), para o instalador rápido.

Uso: python3 deploy/scripts/idp_realm.py <diretório de segredos> <site> <email do admin>

Escreve, sem reescrever o que já exista:

* ``idp_db.txt``: palavra-passe da BD do Keycloak;
* ``idp/admin_id.txt``: id (``sub``) do primeiro utilizador, para criar a organização;
* ``idp/gestao_secret.txt``: segredo do cliente ``perimetro-gestao`` (contas de
  utilizador, só de dentro do contentor, por ``novo_utilizador.sh``);
* ``idp/realm-perimetro.json``: o realm a importar no primeiro arranque, com o segredo
  do cliente do painel (o mesmo de ``oidc_client_secret.txt``) e a palavra-passe
  temporária do primeiro utilizador. O instalador apaga-o depois da importação.

A palavra-passe temporária vai para ``idp/admin_temp.txt`` (0600, só root) e é mostrada
uma vez pelo instalador. No primeiro login o Keycloak obriga a mudá-la e a configurar o
OTP: sem OTP não há sessão (a API e o BFF exigem ``amr`` com ``mfa``).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import uuid
from pathlib import Path
from typing import Any

_SITE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL = re.compile(r"^[^@\s\"'<>\\]{1,64}@[a-z0-9.-]{1,253}$")
KEYCLOAK_UID = 1000  # utilizador da imagem oficial do Keycloak


def build_realm(  # noqa: PLR0913, PLR0917 - os valores gerados pelo instalador
    site: str,
    client_secret: str,
    admin_email: str,
    admin_id: str,
    temp_password: str,
    admin_client_secret: str = "",
) -> dict[str, Any]:
    """Realm "perimetro" segundo docs/idp.md, com OTP obrigatório para todos."""
    if not _SITE.match(site):
        raise ValueError("site inválido (nome DNS em minúsculas, sem esquema nem porta)")
    if not _EMAIL.match(admin_email):
        raise ValueError("email inválido")
    origin = f"https://{site}"
    return {
        "realm": "perimetro",
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "editUsernameAllowed": False,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "bruteForceProtected": True,
        "failureFactor": 5,
        "permanentLockout": False,
        "waitIncrementSeconds": 300,
        "maxFailureWaitSeconds": 900,
        "maxDeltaTimeSeconds": 43200,
        "passwordPolicy": "length(12) and notUsername and notEmail and passwordHistory(3)",
        "accessTokenLifespan": 300,
        "revokeRefreshToken": True,
        "refreshTokenMaxReuse": 0,
        "ssoSessionMaxLifespan": 28800,
        "otpPolicyType": "totp",
        "otpPolicyAlgorithm": "HmacSHA1",
        "otpPolicyDigits": 6,
        "otpPolicyPeriod": 30,
        "otpPolicyLookAheadWindow": 1,
        # Papel composto: na importação, os papéis de clientes dados diretamente a um
        # utilizador perdem-se (o realm-management ainda não existe); um papel do realm
        # com composites resolve-se no fim.
        "roles": {
            "realm": [
                {
                    "name": "gestao-utilizadores",
                    "description": "Só gerir utilizadores (novo_utilizador.sh)",
                    "composite": True,
                    "composites": {"client": {"realm-management": ["manage-users", "view-users"]}},
                }
            ]
        },
        "browserFlow": "browser-mfa",
        "authenticationFlows": [
            {
                "alias": "browser-mfa",
                "description": "Palavra-passe e OTP obrigatórios; amr = pwd + mfa",
                "providerId": "basic-flow",
                "topLevel": True,
                "builtIn": False,
                "authenticationExecutions": [
                    _step("auth-cookie", "ALTERNATIVE", 10),
                    {
                        "flowAlias": "browser-mfa-forms",
                        "requirement": "ALTERNATIVE",
                        "priority": 20,
                        "authenticatorFlow": True,
                        "userSetupAllowed": False,
                    },
                ],
            },
            {
                "alias": "browser-mfa-forms",
                "providerId": "basic-flow",
                "topLevel": False,
                "builtIn": False,
                "authenticationExecutions": [
                    _step("auth-username-password-form", "REQUIRED", 10, "ref-pwd"),
                    # REQUIRED (não CONDITIONAL): quem ainda não tem OTP configura-o no
                    # login; ninguém entra só com a palavra-passe.
                    _step("auth-otp-form", "REQUIRED", 20, "ref-otp"),
                ],
            },
        ],
        "authenticatorConfig": [
            {"alias": "ref-pwd", "config": {"default.reference.value": "pwd"}},
            {"alias": "ref-otp", "config": {"default.reference.value": "mfa"}},
        ],
        "clients": [
            {
                "clientId": "perimetro-painel",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": client_secret,
                "standardFlowEnabled": True,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": False,
                "frontchannelLogout": False,
                "redirectUris": [f"{origin}/auth/callback"],
                "webOrigins": [],
                "attributes": {
                    "pkce.code.challenge.method": "S256",
                    "post.logout.redirect.uris": f"{origin}/",
                    "oauth2.device.authorization.grant.enabled": "false",
                    "oidc.ciba.grant.enabled": "false",
                },
                "protocolMappers": [
                    {
                        "name": "audiencia-api",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {
                            "included.custom.audience": "perimetro-api",
                            "access.token.claim": "true",
                            "id.token.claim": "false",
                        },
                    },
                    {
                        "name": "amr",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-amr-mapper",
                        "config": {
                            "access.token.claim": "true",
                            "id.token.claim": "true",
                            "introspection.token.claim": "true",
                        },
                    },
                ],
            },
            # Só para novo_utilizador.sh, de dentro do contentor: credenciais de cliente,
            # sem login de pessoas. A API de administração não é publicada pelo Caddy, por
            # isso o segredo sozinho não serve a quem está fora do servidor.
            {
                "clientId": "perimetro-gestao",
                "enabled": bool(admin_client_secret),
                "protocol": "openid-connect",
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": admin_client_secret,
                "standardFlowEnabled": False,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": True,
                "redirectUris": [],
                "webOrigins": [],
                # Desde o 26.8.2 (CVE-2026-19688) a API de administração só aceita tokens
                # emitidos para ela: é o âmbito "kc-admin-api" que lhes dá essa audiência.
                "defaultClientScopes": ["basic", "roles", "kc-admin-api"],
            },
        ],
        "users": [
            {
                "id": admin_id,
                "username": admin_email,
                "email": admin_email,
                "emailVerified": True,
                # Nome e apelido preenchidos: sem eles o Keycloak 24+ pede o perfil
                # (VERIFY_PROFILE) antes da palavra-passe e do OTP.
                "firstName": "Administrador",
                "lastName": "Perímetro",
                "enabled": True,
                "requiredActions": ["UPDATE_PASSWORD", "CONFIGURE_TOTP"],
                "credentials": [{"type": "password", "value": temp_password, "temporary": True}],
            },
            {
                "username": "service-account-perimetro-gestao",
                "enabled": True,
                "serviceAccountClientId": "perimetro-gestao",
                "realmRoles": ["gestao-utilizadores"],
            },
        ],
    }


def _step(
    authenticator: str, requirement: str, priority: int, config: str | None = None
) -> dict[str, Any]:
    step: dict[str, Any] = {
        "authenticator": authenticator,
        "requirement": requirement,
        "priority": priority,
        "authenticatorFlow": False,
        "userSetupAllowed": False,
    }
    if config is not None:
        step["authenticatorConfig"] = config
    return step


def _write(path: Path, data: bytes, mode: int = 0o600) -> bool:
    if path.exists():
        return False
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return True


def _share(path: Path, gid: int) -> None:
    if os.geteuid() == 0:
        os.chown(path, 0, gid)
        path.chmod(0o640)


def main(target: Path, site: str, admin_email: str) -> None:
    client_secret = (target / "oidc_client_secret.txt").read_text().strip()
    if not client_secret:
        raise SystemExit("corra primeiro init_secrets.py")
    idp = target / "idp"
    idp.mkdir(mode=0o711, exist_ok=True)
    if _write(target / "idp_db.txt", secrets.token_urlsafe(32).encode()):
        _share(target / "idp_db.txt", 70)  # postgres:alpine (idp-db)
    _write(idp / "admin_id.txt", str(uuid.uuid4()).encode(), 0o644)
    _write(idp / "admin_temp.txt", secrets.token_urlsafe(18).encode())
    if _write(idp / "gestao_secret.txt", secrets.token_urlsafe(32).encode()):
        _share(idp / "gestao_secret.txt", KEYCLOAK_UID)
    realm_path = idp / "realm-perimetro.json"
    if realm_path.exists():
        return
    realm = build_realm(
        site,
        client_secret,
        admin_email.lower(),
        (idp / "admin_id.txt").read_text().strip(),
        (idp / "admin_temp.txt").read_text().strip(),
        (idp / "gestao_secret.txt").read_text().strip(),
    )
    _write(realm_path, json.dumps(realm, ensure_ascii=False, indent=1).encode())
    _share(realm_path, KEYCLOAK_UID)
    # O Keycloak também lê a palavra-passe da BD (Docker secret com o mesmo ficheiro).
    if os.geteuid() == 0:
        os.chown(target / "idp_db.txt", KEYCLOAK_UID, 70)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
