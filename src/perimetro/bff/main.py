"""Arranque do BFF (uvicorn). Configuração por variáveis de ambiente; segredos por
ficheiro (Docker secrets). Recusa arrancar se o papel da BD tiver privilégios a mais
ou se a descoberta OIDC falhar."""

from __future__ import annotations

import base64
import logging
import os
import threading
import time

import httpx
import uvicorn
from fastapi import FastAPI

from perimetro.api.auth import TokenVerifier, jwks_source
from perimetro.bff.app import BffServices, BffSettings, create_bff
from perimetro.bff.oidc import OidcClient, OidcError, OidcSettings, ProviderMetadata, discover
from perimetro.bff.ratelimit import DEFAULT_LIMITS, RateLimits
from perimetro.bff.sessions import SessionStore, derive_keys
from perimetro.core.config import db_dsn, secret_file
from perimetro.core.logs import setup_logging

log = logging.getLogger("perimetro.bff")
PURGE_INTERVAL = 600


def _discover(http: httpx.Client, issuer: str) -> ProviderMetadata:
    # Com o IdP incluído (ADR 0044) o emissor passa pelo Caddy, que pode ainda estar a
    # obter o certificado ACME no primeiro arranque: a espera é configurável.
    attempts = max(1, int(os.environ.get("PERIMETRO_IDP_WAIT_SECONDS", "60")) // 2)
    for attempt in range(attempts):
        try:
            return discover(http, issuer)
        except (OidcError, httpx.HTTPError):
            if attempt == attempts - 1:
                raise
            log.warning("IdP ainda indisponível; nova tentativa em 2 s")
            time.sleep(2)
    raise RuntimeError("inalcançável")  # pragma: no cover


def build() -> FastAPI:
    origin = os.environ["PERIMETRO_PUBLIC_ORIGIN"]
    issuer = os.environ["PERIMETRO_OIDC_ISSUER"]
    client_id = os.environ["PERIMETRO_OIDC_CLIENT_ID"]
    master = base64.b64decode(secret_file("PERIMETRO_BFF_KEY_FILE"), validate=True)
    session_key, login_key = derive_keys(master)
    # Pedidos ao IdP: verificação TLS sempre ligada (SSL_CERT_FILE no laboratório).
    idp_http = httpx.Client(timeout=10.0, follow_redirects=False, trust_env=True)
    metadata = _discover(idp_http, issuer)
    oidc = OidcClient(
        OidcSettings(
            issuer=issuer,
            client_id=client_id,
            client_secret=secret_file("PERIMETRO_OIDC_CLIENT_SECRET_FILE"),
            redirect_uri=f"{origin}/auth/callback",
            post_logout_redirect_uri=f"{origin}/",
        ),
        metadata,
        idp_http,
        TokenVerifier(
            issuer=issuer,
            audience=client_id,
            keys=jwks_source(metadata.jwks_uri),
        ),
    )
    os.environ.setdefault("PERIMETRO_DB_USER", "perimetro_bff")
    sessions = SessionStore(db_dsn(), session_key)
    sessions.open()
    api = httpx.Client(follow_redirects=False, trust_env=False)
    services = BffServices(
        settings=BffSettings(public_origin=origin, api_base_url=os.environ["PERIMETRO_API_URL"]),
        oidc=oidc,
        sessions=sessions,
        login_key=login_key,
        api=api,
        limits=RateLimits.from_spec(os.environ.get("PERIMETRO_BFF_LIMITS", DEFAULT_LIMITS)),
    )

    def purge() -> None:
        while True:
            time.sleep(PURGE_INTERVAL)
            try:
                removed = sessions.purge_expired()
                if removed:
                    log.info("sessões expiradas removidas", extra={"total": removed})
            except Exception:  # o ciclo de limpeza nunca pode morrer
                log.exception("falha a limpar sessões")

    threading.Thread(target=purge, name="purge-sessoes", daemon=True).start()
    return create_bff(services)


def main() -> None:  # pragma: no cover - testado no Compose
    setup_logging()
    uvicorn.run(
        build(),
        host="0.0.0.0",  # noqa: S104  # nosec B104
        port=int(os.environ.get("PERIMETRO_BFF_PORT", "8080")),
        server_header=False,
        date_header=False,
        forwarded_allow_ips=os.environ.get("PERIMETRO_TRUSTED_PROXY", "127.0.0.1"),
        proxy_headers=True,
        log_config=None,
        access_log=False,
        timeout_keep_alive=5,
        limit_concurrency=200,
        h11_max_incomplete_event_size=16 * 1024,
    )


if __name__ == "__main__":  # pragma: no cover
    main()
