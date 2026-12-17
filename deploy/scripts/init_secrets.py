#!/usr/bin/env python3
"""Gera os segredos de uma instalação nova em ./secrets (0700/0600) e a ACL do broker.

Uso: python3 deploy/scripts/init_secrets.py [diretório]   (por omissão: ./secrets)

Não reescreve segredos existentes. Nada daqui vai para o git (.gitignore).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROLES = ("orchestrator", "processor", "egress", "worker-ports", "worker-web", "worker-vuln")
KEY_ID = "orq-1"
HERE = Path(__file__).resolve().parent


# Grupo que pode ler cada segredo montado no contentor (o Compose sem Swarm monta os
# ficheiros com o dono e as permissões do anfitrião). 0640 + grupo do serviço.
SERVICE_GID = {
    "postgres_admin.txt": 70,  # postgres:alpine; o db-init entra no grupo 70 (group_add)
    "postgres_owner.txt": 10001,
    "postgres_app.txt": 10001,
    "postgres_bff.txt": 10001,
    "postgres_intel.txt": 10001,  # serviço intel (feeds KEV e EPSS) e db-init
    "bff_key.b64": 10001,  # só montado no BFF
    "oidc_client_secret.txt": 10001,  # BFF (e o IdP do laboratório)
    "signing-orq-1.pem": 10001,  # só montado no orquestrador
    "alert-key.pem": 10001,  # chave privada dos alertas: só no serviço de alertas
    "alert-pub.pem": 10001,  # chave pública dos alertas: só na API
    "smtp_password.txt": 10001,  # serviço de alertas; vazio = SMTP sem autenticação
    "hibp_key.txt": 10001,  # serviço intel; vazio = sem consulta ao HIBP (ADR 0040)
    "scan-broker.acl": 1000,  # redis:alpine
    "broker_worker-ports.txt": 10001,
    "broker_worker-web.txt": 10001,
    "broker_worker-vuln.txt": 10001,
    "broker_orchestrator.txt": 10001,
    "broker_processor.txt": 10001,
    "broker_egress.txt": 10002,  # controlador de egress
}


def _write(path: Path, data: bytes) -> None:
    if path.exists():
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


# Ficheiros que têm de pertencer ao utilizador do serviço (load_master_key exige dono e
# 0400/0600). Só montados no processador.
SERVICE_OWNER = {"kek.b64": 10001}


def _share_with_service(path: Path) -> None:
    owner = SERVICE_OWNER.get(path.name)
    if owner is not None and os.geteuid() == 0:
        os.chown(path, owner, owner)
        path.chmod(0o400)
        return
    gid = SERVICE_GID.get(path.name)
    if gid is None:
        return
    if os.geteuid() != 0:
        print(f"aviso: corra como root para dar acesso ao grupo {gid} em {path.name}")
        return
    os.chown(path, 0, gid)
    path.chmod(0o640)


def main(target: Path) -> None:
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in (
        "postgres_admin",
        "postgres_owner",
        "postgres_app",
        "postgres_bff",
        "postgres_intel",
    ):
        _write(target / f"{name}.txt", secrets.token_urlsafe(32).encode())
    _write(target / "kek.b64", base64.b64encode(secrets.token_bytes(32)))
    _write(target / "bff_key.b64", base64.b64encode(secrets.token_bytes(32)))
    # Gerado para o laboratório; em produção, substituir pelo segredo do cliente no IdP.
    _write(target / "oidc_client_secret.txt", secrets.token_urlsafe(32).encode())
    keyring = target / "keyring"
    keyring.mkdir(mode=0o755, exist_ok=True)
    signing = target / f"signing-{KEY_ID}.pem"
    if not signing.exists():
        key = Ed25519PrivateKey.generate()
        _write(
            signing,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        (keyring / f"{KEY_ID}.pub").write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    # Alertas (ADR 0018): a API sela os segredos dos webhooks com a pública; só o serviço
    # de alertas tem a privada para os abrir.
    alert_key = target / "alert-key.pem"
    if not alert_key.exists():
        akey = X25519PrivateKey.generate()
        _write(
            alert_key,
            akey.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        (target / "alert-pub.pem").unlink(missing_ok=True)
        _write(
            target / "alert-pub.pem",
            akey.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
    # Backups (ADR 0020): o servidor cifra para a pública; a privada só serve para repor
    # e deve sair do servidor para o cofre do operador depois de gerada.
    backup_key = target / "backup-key.pem"
    if not backup_key.exists() and not (target / "backup-pub.pem").exists():
        bkey = X25519PrivateKey.generate()
        _write(
            backup_key,
            bkey.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        _write(
            target / "backup-pub.pem",
            bkey.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
        print(f"ATENÇÃO: guarde {backup_key} fora deste servidor e apague-o daqui.")
    # Preencher com a palavra-passe do servidor SMTP, se o envio de email a exigir.
    _write(target / "smtp_password.txt", b"")
    # Chave da API do Have I Been Pwned (paga), se quiser as contas em fugas de dados.
    _write(target / "hibp_key.txt", b"")
    acl = (HERE.parent / "redis" / "scan-broker.acl.template").read_text()
    for role in ROLES:
        path = target / f"broker_{role}.txt"
        _write(path, secrets.token_urlsafe(32).encode())
        digest = hashlib.sha256(path.read_bytes().strip()).hexdigest()
        acl = acl.replace(f"@HASH_{role}@", digest)
    if re.search(r"@HASH_[a-z-]+@", acl):
        raise SystemExit("modelo de ACL com papéis desconhecidos")
    # O formato de ACL do Redis não aceita comentários: ficam só no modelo.
    acl = "".join(line + "\n" for line in acl.splitlines() if line and not line.startswith("#"))
    acl_path = target / "scan-broker.acl"
    acl_path.unlink(missing_ok=True)
    _write(acl_path, acl.encode())
    target.chmod(0o711)  # os contentores atravessam o diretório; não o listam
    for path in target.iterdir():
        if path.is_file():
            _share_with_service(path)
    print(f"segredos em {target}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("secrets"))
