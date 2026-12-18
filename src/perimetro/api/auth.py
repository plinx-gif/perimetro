"""Verificação de tokens OIDC (JWT de acesso) emitidos pelo IdP configurado.

Regras (OWASP ASVS 5.0, cap. 9 e 10; RFC 8725):

* algoritmos numa lista fechada de assimétricos; ``none`` e HMAC nunca são aceites,
  o que fecha a confusão de algoritmos com a chave pública;
* a chave vem do JWKS do emissor e é escolhida pelo ``kid``; o ``alg`` do cabeçalho
  tem de coincidir com o tipo da chave;
* ``iss``, ``aud``, ``exp``, ``iat`` e ``sub`` são obrigatórios; folga de 30 s;
* MFA obrigatória por omissão: o ``amr`` tem de conter um valor configurado.

O que isto não garante: a qualidade do IdP. Se o Keycloak/Entra for comprometido ou
emitir ``amr`` sem MFA real, a API não o consegue detetar (ver docs/threat-model.md).
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, Protocol

import jwt

ALLOWED_ALGORITHMS = ("RS256", "PS256", "ES256", "EdDSA")
MAX_TOKEN_LENGTH = 8192


class AuthError(Exception):
    """Token ausente, inválido ou sem os requisitos exigidos. Mensagem sem detalhes."""


class MfaRequiredError(AuthError):
    """Token válido, mas sem o segundo fator no ``amr`` (o BFF pede um login novo)."""


class SigningKeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


@dataclass(frozen=True, slots=True)
class Principal:
    issuer: str
    subject: str
    email: str | None
    amr: frozenset[str]


class TokenVerifier:
    def __init__(  # noqa: PLR0913 - argumentos só por nome, todos de configuração
        self,
        *,
        issuer: str,
        audience: str,
        keys: SigningKeySource,
        require_mfa: bool = True,
        mfa_amr_values: Collection[str] = ("mfa",),
        leeway_seconds: int = 30,
    ) -> None:
        if not issuer.startswith("https://"):
            raise ValueError("o emissor OIDC tem de usar https")
        if not audience:
            raise ValueError("audience obrigatória")
        self._issuer = issuer
        self._audience = audience
        self._keys = keys
        self._require_mfa = require_mfa
        self._mfa_values = frozenset(mfa_amr_values)
        self._leeway = leeway_seconds

    def _decode(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError("token inválido") from exc
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise AuthError("token inválido")
        try:
            signing_key = self._keys.get_signing_key_from_jwt(token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key=signing_key,  # PyJWK: o alg do token tem de ser o da chave
                algorithms=list(ALLOWED_ALGORITHMS),
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, KeyError, ValueError, TypeError) as exc:
            raise AuthError("token inválido") from exc

        return claims

    def verify(self, token: str) -> Principal:
        return self.verify_claims(token)[0]

    def verify_claims(self, token: str) -> tuple[Principal, dict[str, Any]]:
        """Como ``verify``, mas devolve também as claims (o BFF precisa do ``nonce``)."""
        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise AuthError("token inválido")
        claims = self._decode(token)
        subject = claims.get("sub")
        if not isinstance(subject, str) or not 0 < len(subject) <= 255:
            raise AuthError("token inválido")
        raw_amr = claims.get("amr", [])
        amr = (
            frozenset(v for v in raw_amr if isinstance(v, str))
            if isinstance(raw_amr, list)
            else frozenset()
        )
        if self._require_mfa and not (amr & self._mfa_values):
            raise MfaRequiredError("autenticação multifator exigida")
        email = claims.get("email")
        principal = Principal(
            issuer=self._issuer,
            subject=subject,
            email=email if isinstance(email, str) and len(email) <= 320 else None,
            amr=amr,
        )
        return principal, claims


def jwks_source(jwks_url: str) -> SigningKeySource:
    """Cliente JWKS com cache. Só https."""
    if not jwks_url.startswith("https://"):
        raise ValueError("o JWKS tem de usar https")
    return jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)


class StaticJwks:
    """JWKS lido de um ficheiro: instalações sem acesso ao IdP a partir da API e
    laboratório. Mesmas regras que o cliente remoto: a chave é escolhida pelo ``kid``."""

    def __init__(self, path: str) -> None:
        with open(path, encoding="utf-8") as fh:
            self._set = jwt.PyJWKSet.from_json(fh.read())

    def get_signing_key_from_jwt(self, token: str) -> Any:
        kid = jwt.get_unverified_header(token).get("kid")
        for key in self._set.keys:
            if key.key_id == kid:
                return key
        raise jwt.PyJWKError("kid desconhecido")
