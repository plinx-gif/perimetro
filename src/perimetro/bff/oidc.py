"""Cliente OIDC do BFF: authorization code com PKCE (S256), cliente confidencial.

Regras (OAuth 2.0 Security BCP, RFC 9700; OIDC Core; ASVS 5.0 cap. 10):

* descoberta com ``issuer`` exatamente igual ao configurado (mix-up) e todos os
  endpoints em https;
* ``state`` e ``nonce`` aleatórios (256 bits) e ``code_verifier`` de 86 caracteres;
* o código é trocado no endpoint de token com autenticação ``client_secret_basic``;
  nenhum pedido ao IdP segue redirecionamentos;
* o ID token é validado como os tokens de acesso (assinatura, algoritmo, ``iss``,
  ``exp``, MFA), com ``aud`` = ``client_id`` e o ``nonce`` da transação.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx

from perimetro.api.auth import AuthError, MfaRequiredError, Principal, TokenVerifier

MAX_TOKEN_LENGTH = 8192
MAX_RESPONSE_BYTES = 64 * 1024
TIMEOUT = httpx.Timeout(10.0, connect=5.0)


class OidcError(Exception):
    """Falha na interação com o IdP. A mensagem é genérica (vai para os registos)."""


class MfaMissingError(OidcError):
    """Login sem o segundo fator no ``amr``. Acontece no Keycloak quando o OTP é
    configurado durante o próprio login (ADR 0044): o fator ainda não foi usado. O BFF
    manda entrar outra vez com ``prompt=login``."""


@dataclass(frozen=True, slots=True)
class OidcSettings:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    post_logout_redirect_uri: str
    scopes: tuple[str, ...] = ("openid", "email")


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    end_session_endpoint: str | None


@dataclass(frozen=True, slots=True)
class TokenSet:
    access_token: str
    expires_in: int
    refresh_token: str | None
    id_token: str | None


@dataclass(frozen=True, slots=True)
class LoginRequest:
    """Valores de uma transação de login, guardados (cifrados) no cookie de login."""

    state: str
    nonce: str
    code_verifier: str

    @classmethod
    def new(cls) -> LoginRequest:
        return cls(
            state=secrets.token_urlsafe(32),
            nonce=secrets.token_urlsafe(32),
            code_verifier=secrets.token_urlsafe(64),
        )

    @property
    def code_challenge(self) -> str:
        digest = hashlib.sha256(self.code_verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _https(url: object) -> str:
    if not isinstance(url, str) or len(url) > 2048:
        raise OidcError("metadados OIDC inválidos")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise OidcError("os endpoints OIDC têm de usar https")
    return url


def _json(response: httpx.Response) -> dict[str, Any]:
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise OidcError("resposta do IdP demasiado grande")
    try:
        data = response.json()
    except (ValueError, RecursionError) as exc:
        raise OidcError("resposta do IdP não é JSON") from exc
    if not isinstance(data, dict):
        raise OidcError("resposta do IdP inválida")
    return data


def discover(http: httpx.Client, issuer: str) -> ProviderMetadata:
    _https(issuer)
    response = http.get(
        issuer.rstrip("/") + "/.well-known/openid-configuration",
        timeout=TIMEOUT,
        follow_redirects=False,
    )
    if response.status_code != 200:
        raise OidcError("descoberta OIDC falhou")
    data = _json(response)
    if data.get("issuer") != issuer:
        # Proteção contra mix-up: os metadados têm de ser do emissor configurado.
        raise OidcError("o emissor dos metadados não coincide com o configurado")
    methods = data.get("code_challenge_methods_supported")
    if isinstance(methods, list) and "S256" not in methods:
        raise OidcError("o IdP não anuncia PKCE S256")
    end_session = data.get("end_session_endpoint")
    return ProviderMetadata(
        authorization_endpoint=_https(data.get("authorization_endpoint")),
        token_endpoint=_https(data.get("token_endpoint")),
        jwks_uri=_https(data.get("jwks_uri")),
        end_session_endpoint=_https(end_session) if end_session is not None else None,
    )


class OidcClient:
    def __init__(
        self,
        settings: OidcSettings,
        metadata: ProviderMetadata,
        http: httpx.Client,
        id_tokens: TokenVerifier,
    ) -> None:
        _https(settings.redirect_uri)
        if not settings.client_id or len(settings.client_secret) < 16:
            raise ValueError("client_id e client_secret (16+ caracteres) obrigatórios")
        self._settings = settings
        self._metadata = metadata
        self._http = http
        self._id_tokens = id_tokens

    def authorization_url(self, login: LoginRequest, *, reauthenticate: bool = False) -> str:
        """``reauthenticate``: ``prompt=login`` (OIDC Core 3.1.2.1), para o IdP pedir os
        fatores outra vez mesmo com sessão SSO aberta (ver MfaMissingError)."""
        params = {
            "response_type": "code",
            "client_id": self._settings.client_id,
            "redirect_uri": self._settings.redirect_uri,
            "scope": " ".join(self._settings.scopes),
            "state": login.state,
            "nonce": login.nonce,
            "code_challenge": login.code_challenge,
            "code_challenge_method": "S256",
        }
        if reauthenticate:
            params["prompt"] = "login"
        separator = "&" if urlsplit(self._metadata.authorization_endpoint).query else "?"
        return self._metadata.authorization_endpoint + separator + urlencode(params)

    def _token_request(self, form: dict[str, str]) -> TokenSet:
        # RFC 6749 2.3.1: client_id e segredo codificados antes do Basic.
        user = quote(self._settings.client_id, safe="")
        password = quote(self._settings.client_secret, safe="")
        try:
            response = self._http.post(
                self._metadata.token_endpoint,
                data=form,
                auth=(user, password),
                headers={"Accept": "application/json"},
                timeout=TIMEOUT,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            raise OidcError("IdP inacessível") from exc
        if response.status_code != 200:
            raise OidcError(f"o IdP recusou o pedido de token ({response.status_code})")
        data = _json(response)
        access = data.get("access_token")
        if not isinstance(access, str) or not 0 < len(access) <= MAX_TOKEN_LENGTH:
            raise OidcError("resposta de token sem access_token válido")
        if str(data.get("token_type", "")).lower() != "bearer":
            raise OidcError("tipo de token não suportado")
        expires = data.get("expires_in", 300)
        if isinstance(expires, bool) or not isinstance(expires, int) or not 0 < expires <= 86400:
            raise OidcError("expires_in inválido")
        refresh = data.get("refresh_token")
        id_token = data.get("id_token")
        for value in (refresh, id_token):
            if value is not None and (
                not isinstance(value, str) or not 0 < len(value) <= MAX_TOKEN_LENGTH
            ):
                raise OidcError("token inválido na resposta")
        return TokenSet(
            access_token=access,
            expires_in=expires,
            refresh_token=refresh,
            id_token=id_token,
        )

    def exchange_code(self, code: str, login: LoginRequest) -> TokenSet:
        if not code or len(code) > 2048:
            raise OidcError("código de autorização inválido")
        return self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._settings.redirect_uri,
                "code_verifier": login.code_verifier,
            }
        )

    def refresh(self, refresh_token: str) -> TokenSet:
        return self._token_request({"grant_type": "refresh_token", "refresh_token": refresh_token})

    def verify_id_token(self, id_token: str | None, login: LoginRequest) -> Principal:
        if id_token is None:
            raise OidcError("resposta de token sem id_token")
        try:
            principal, claims = self._id_tokens.verify_claims(id_token)
        except MfaRequiredError as exc:
            raise MfaMissingError(f"id_token recusado: {exc}") from exc
        except AuthError as exc:
            raise OidcError(f"id_token recusado: {exc}") from exc
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce, login.nonce):
            raise OidcError("nonce do id_token não coincide")
        azp = claims.get("azp")
        if azp is not None and azp != self._settings.client_id:
            raise OidcError("azp do id_token não coincide")
        return principal

    def logout_url(self, id_token: str | None) -> str:
        endpoint = self._metadata.end_session_endpoint
        if endpoint is None:
            return "/"
        params = {
            "client_id": self._settings.client_id,
            "post_logout_redirect_uri": self._settings.post_logout_redirect_uri,
        }
        if id_token:
            params["id_token_hint"] = id_token
        separator = "&" if urlsplit(endpoint).query else "?"
        return endpoint + separator + urlencode(params)
