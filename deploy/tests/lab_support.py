"""Apoio ao laboratório: TXT de verificação, IdP de teste (JWKS + tokens) e CA TLS.

  python3 -I deploy/tests/lab_support.py prepare   # TXT, chave do IdP, CA e certificados

Tudo isto só existe em secrets/lab/ e só é montado pela sobreposição do laboratório.
"""

from __future__ import annotations

import datetime
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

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


# Dono dos ficheiros de chave montados em cada contentor do laboratório.
TLS_OWNERS = {"idp": 10001, "site": 10004, "webhook": 10001, "kms": 100, "hibp": 10001}


def _private_file(path: Path, data: bytes, uid: int) -> None:
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    if os.geteuid() == 0:
        os.chown(path, uid, uid)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def make_tls() -> None:
    """CA do laboratório (válida 2 dias) e certificados do IdP, do painel e do recetor
    de webhooks."""
    tls = LAB / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    tls.chmod(0o755)
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Perimetro laboratorio CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    (tls / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tls / "ca.crt").chmod(0o644)
    for name, host in (
        ("idp", "idp.lab.invalid"),
        ("site", "perimetro.lab.invalid"),
        ("webhook", "recetor.lab.invalid"),
        ("kms", "kms.lab.invalid"),  # OpenBao do laboratório (utilizador 100)
        ("hibp", "hibp.lab.invalid"),  # simulador da API do HIBP
    ):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            # Python 3.13 (VERIFY_X509_STRICT) exige o AKI nos certificados finais.
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (tls / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (tls / f"{name}.crt").chmod(0o644)
        _private_file(tls / f"{name}.key", _pem_key(key), TLS_OWNERS[name])
    # O Caddy importa tls.d/*.caddy: no laboratório, o certificado da CA de teste.
    snippet = LAB / "caddy-tls"
    snippet.mkdir(exist_ok=True)
    snippet.chmod(0o755)
    (snippet / "lab.caddy").write_text("tls /etc/caddy/lab/site.crt /etc/caddy/lab/site.key\n")
    (snippet / "lab.caddy").chmod(0o644)


def prepare() -> None:
    LAB.mkdir(parents=True, exist_ok=True)
    LAB.chmod(0o755)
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
    if os.geteuid() == 0:
        os.chown(key_path, 10001, 10001)  # lido pelo IdP do laboratório (utilizador 10001)
    make_tls()
    make_keycloak()
    set_rebind_ip("172.31.250.100")
    set_hibp_mode("normal")


def set_hibp_mode(mode: str, key: str | None = None) -> None:
    """Modo do simulador do HIBP (normal, 429, grande, lixo) e a chave que ele aceita."""
    d = LAB / "hibp"
    d.mkdir(exist_ok=True)
    d.chmod(0o755)
    (d / "modo").write_text(mode + "\n")
    (d / "modo").chmod(0o644)
    if key is not None:
        (d / "chave").write_text(key + "\n")
        (d / "chave").chmod(0o644)  # chave falsa, só do laboratório


def set_rebind_ip(ip: str) -> None:
    """IP que o servidor de rebinding do laboratório dá aos nomes de rb(x).example.com."""
    d = LAB / "rebind"
    d.mkdir(exist_ok=True)
    d.chmod(0o755)
    tmp = d / "ip.tmp"
    tmp.write_text(ip + "\n")
    tmp.chmod(0o644)
    tmp.replace(d / "ip")


def make_keycloak() -> None:
    """Palavra-passe dos utilizadores e segredo TOTP do Keycloak do laboratório (gerados
    em cada preparação; lidos pelo Keycloak e pelo teste, uid 10001)."""
    kc = LAB / "keycloak"
    kc.mkdir(exist_ok=True)
    kc.chmod(0o755)
    for name in ("password", "otp"):
        if not (kc / name).exists():
            _private_file(kc / name, secrets.token_hex(16).encode(), 10001)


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
