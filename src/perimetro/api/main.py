"""Arranque da API (uvicorn). Configuração por variáveis de ambiente; segredos por
ficheiro. Recusa arrancar se a BD violar a ADR 0005 (``Database.open``)."""

from __future__ import annotations

import os
from pathlib import Path

import uvicorn
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from perimetro.api.app import Services, create_app
from perimetro.api.auth import SigningKeySource, StaticJwks, TokenVerifier, jwks_source
from perimetro.core.config import db_dsn
from perimetro.core.logs import setup_logging
from perimetro.core.verification import DnsTxtLookup
from perimetro.db.session import Database


def _keys() -> SigningKeySource:
    path = os.environ.get("PERIMETRO_OIDC_JWKS_FILE")
    if path:
        return StaticJwks(path)
    return jwks_source(os.environ["PERIMETRO_OIDC_JWKS_URL"])


def build() -> object:
    db = Database(db_dsn(), max_size=int(os.environ.get("PERIMETRO_DB_POOL", "8")))
    db.open()
    verifier = TokenVerifier(
        issuer=os.environ["PERIMETRO_OIDC_ISSUER"],
        audience=os.environ["PERIMETRO_OIDC_AUDIENCE"],
        keys=_keys(),
    )
    txt = DnsTxtLookup(nameservers=[os.environ["PERIMETRO_RESOLVER"]])
    return create_app(
        Services(
            db=db,
            verifier=verifier,
            txt_lookup=txt,
            alert_public_key=_alert_public_key(),
            lab=os.environ.get("PERIMETRO_ALLOW_LAB") == "1",
        )
    )


def _alert_public_key() -> X25519PublicKey | None:
    path = os.environ.get("PERIMETRO_ALERT_PUBLIC_KEY_FILE")
    if not path:
        return None
    key = load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, X25519PublicKey):
        raise TypeError("a chave pública dos alertas tem de ser X25519")
    return key


def main() -> None:  # pragma: no cover - testado no Compose
    setup_logging()
    uvicorn.run(
        build(),  # type: ignore[arg-type]
        # Dentro do contentor; só o proxy (ou a porta local do lab) a expõe.
        host="0.0.0.0",  # noqa: S104  # nosec B104
        port=int(os.environ.get("PERIMETRO_API_PORT", "8000")),
        server_header=False,
        date_header=False,
        # Atrás do Caddy (passo 6), só o IP do proxy é de confiança para X-Forwarded-For.
        forwarded_allow_ips=os.environ.get("PERIMETRO_TRUSTED_PROXY", "127.0.0.1"),
        proxy_headers=True,
        log_config=None,
        access_log=False,
        timeout_keep_alive=5,
        limit_concurrency=100,
        h11_max_incomplete_event_size=16 * 1024,
    )


if __name__ == "__main__":  # pragma: no cover
    main()
