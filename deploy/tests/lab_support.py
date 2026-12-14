"""Apoio ao laboratório: TXT de verificação e IdP de teste (JWKS + tokens).

  python3 -I deploy/tests/lab_support.py prepare   # TXT fixo e chave do IdP de teste

Tudo isto só existe em secrets/lab/ e só é montado pela sobreposição do laboratório.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

LAB = Path(__file__).resolve().parents[2] / "secrets" / "lab"
ISSUER = "https://idp.lab.invalid/realms/lab"
AUDIENCE = "perimetro-api"
FIXED_TOKEN = "laboratorio-perimetro-nao-e-segredo"  # noqa: S105 - público, só no lab
KID = "lab-1"


def write_txt(value: str) -> None:
    """Publica o TXT de verificação de example.com no resolver do laboratório."""
    if not value.replace("-", "").replace("_", "").replace("=", "").isalnum():
        raise ValueError("valor TXT inesperado")
    (LAB / "unbound").mkdir(parents=True, exist_ok=True)
    line = f"local-data: '_perimetro-verify.example.com. 60 IN TXT \"{value}\"'\n"
    (LAB / "unbound" / "txt.conf").write_text("server:\n    " + line)


def prepare() -> None:
    LAB.mkdir(parents=True, exist_ok=True)
    write_txt(f"perimetro-verify={FIXED_TOKEN}")
    key_path = LAB / "idp-key.pem"
    if not key_path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public.update({"kid": KID, "alg": "RS256", "use": "sig"})
    jwks = LAB / "jwks.json"
    jwks.write_text(json.dumps({"keys": [public]}))
    jwks.chmod(0o644)


def token(sub: str, *, mfa: bool = True, **claims: Any) -> str:
    key = serialization.load_pem_private_key((LAB / "idp-key.pem").read_bytes(), password=None)
    now = int(time.time())
    body: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": sub,
        "iat": now,
        "exp": now + 600,
        "amr": ["pwd", "otp", "mfa"] if mfa else ["pwd"],
    }
    body.update(claims)
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": KID})  # type: ignore[arg-type]


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    else:
        sys.exit(__doc__)
