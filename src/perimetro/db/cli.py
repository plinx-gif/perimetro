"""Administração da BD na linha de comandos (serviço db-init e operador).

  python -m perimetro.db.cli init          # papéis, base de dados e migrações
  python -m perimetro.db.cli create-org NOME ISSUER SUBJECT   # organização + 1.º admin
  python -m perimetro.db.cli add-member ORG_ID ISSUER SUBJECT PAPEL  # admin|analyst|viewer
  python -m perimetro.db.cli rotate-kek    # re-embrulha as DEK com a KEK nova (ADR 0020)
  python -m perimetro.db.cli migrate-kms   # passa as DEK da KEK local para o KMS (ADR 0041)
  python -m perimetro.db.cli rewrap-kms    # depois de rodar a chave no KMS (ADR 0041)

``init`` usa o superutilizador só para criar papéis e a BD; as migrações correm como
``perimetro_owner``. ``create-org`` corre como ``perimetro_app`` (sob RLS) e precisa da
KEK para criar a chave de dados da organização.
"""

from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

import psycopg

from perimetro.core.config import db_dsn, secret_file
from perimetro.core.crypto import load_master_key
from perimetro.core.vault import VaultTransit, kek_from_env
from perimetro.db.admin import add_member, create_organization
from perimetro.db.bootstrap import OWNER_ROLE, bootstrap
from perimetro.db.keys import rewrap_kms, rotate_kek
from perimetro.db.migrate import migrate
from perimetro.db.session import Database


def _wait(dsn: str) -> None:
    for attempt in range(60):
        try:
            with psycopg.connect(dsn):
                return
        except psycopg.OperationalError:
            if attempt == 59:
                raise
            time.sleep(1)


def init() -> None:
    admin = db_dsn("PERIMETRO_DB_ADMIN_USER", "PERIMETRO_DB_ADMIN_PASSWORD_FILE")
    admin = psycopg.conninfo.make_conninfo(admin, dbname="postgres")
    _wait(admin)
    dbname = os.environ.get("PERIMETRO_DB_NAME", "perimetro")
    bootstrap(
        admin,
        dbname,
        secret_file("PERIMETRO_DB_OWNER_PASSWORD_FILE"),
        secret_file("PERIMETRO_DB_PASSWORD_FILE"),
        secret_file("PERIMETRO_DB_BFF_PASSWORD_FILE"),
        # Opcional: instalações anteriores à v1.2 não têm o segredo do intel.
        secret_file("PERIMETRO_DB_INTEL_PASSWORD_FILE")
        if os.environ.get("PERIMETRO_DB_INTEL_PASSWORD_FILE")
        else None,
    )
    os.environ.setdefault("PERIMETRO_DB_OWNER_USER", OWNER_ROLE)
    applied = migrate(db_dsn("PERIMETRO_DB_OWNER_USER", "PERIMETRO_DB_OWNER_PASSWORD_FILE"))
    print(f"migrações aplicadas: {applied or 'nenhuma (atualizada)'}")


def create_org(name: str, issuer: str, subject: str) -> None:
    master = kek_from_env(os.environ)  # ficheiro ou KMS (ADR 0041)
    db = Database(db_dsn(), max_size=1)
    db.open()
    try:
        user = db.resolve_user(issuer, subject, None)
        print(create_organization(db, master, name, user))
    finally:
        db.close()


def add_org_member(org: str, issuer: str, subject: str, role: str) -> None:
    org_id = uuid.UUID(org)  # ValueError antes de tocar na BD
    if role not in {"admin", "analyst", "viewer"}:
        raise ValueError("papel inválido (admin, analyst ou viewer)")
    db = Database(db_dsn(), max_size=1)
    db.open()
    try:
        add_member(db, org_id, db.resolve_user(issuer, subject, None), role)
        print(f"{subject} adicionado a {org_id} como {role}")
    finally:
        db.close()


def rotate() -> None:
    """KEK antiga em PERIMETRO_KEK_FILE/ID, nova em PERIMETRO_NEW_KEK_FILE/ID. Corre
    como perimetro_owner. Pode ser repetida: só toca no que ainda está na antiga."""
    old = load_master_key(os.environ["PERIMETRO_KEK_ID"], Path(os.environ["PERIMETRO_KEK_FILE"]))
    new = load_master_key(
        os.environ["PERIMETRO_NEW_KEK_ID"], Path(os.environ["PERIMETRO_NEW_KEK_FILE"])
    )
    os.environ.setdefault("PERIMETRO_DB_OWNER_USER", OWNER_ROLE)
    owner = db_dsn("PERIMETRO_DB_OWNER_USER", "PERIMETRO_DB_OWNER_PASSWORD_FILE")
    print(f"DEK re-embrulhadas com {new.kek_id}: {rotate_kek(owner, old, new)}")


def migrate_to_kms() -> None:
    """Passa as DEK da KEK local (PERIMETRO_KEK_PREVIOUS_FILE/ID) para o KMS
    (PERIMETRO_KMS_*). Corre como perimetro_owner; repetível (ADR 0041)."""
    old = load_master_key(
        os.environ["PERIMETRO_KEK_PREVIOUS_ID"], Path(os.environ["PERIMETRO_KEK_PREVIOUS_FILE"])
    )
    kms = kek_from_env({k: v for k, v in os.environ.items() if "PREVIOUS" not in k})
    if not isinstance(kms, VaultTransit):
        raise SystemExit("falta PERIMETRO_KMS_ADDR")
    os.environ.setdefault("PERIMETRO_DB_OWNER_USER", OWNER_ROLE)
    owner = db_dsn("PERIMETRO_DB_OWNER_USER", "PERIMETRO_DB_OWNER_PASSWORD_FILE")
    print(f"DEK passadas para o KMS ({kms.kek_id}): {rotate_kek(owner, old, kms)}")


def rewrap_in_kms() -> None:
    """Depois de rodar a chave no KMS, passa as DEK para a versão nova (ADR 0041)."""
    kms = kek_from_env(os.environ)
    if not isinstance(kms, VaultTransit):
        raise SystemExit("falta PERIMETRO_KMS_ADDR")
    os.environ.setdefault("PERIMETRO_DB_OWNER_USER", OWNER_ROLE)
    owner = db_dsn("PERIMETRO_DB_OWNER_USER", "PERIMETRO_DB_OWNER_PASSWORD_FILE")
    print(f"DEK re-embrulhadas na versão nova da chave do KMS: {rewrap_kms(owner, kms)}")


def main(argv: list[str]) -> int:
    if argv[:1] == ["init"] and len(argv) == 1:
        init()
        return 0
    if argv[:1] == ["create-org"] and len(argv) == 4:
        create_org(*argv[1:])
        return 0
    if argv[:1] == ["add-member"] and len(argv) == 5:
        add_org_member(*argv[1:])
        return 0
    simple = {"rotate-kek": rotate, "migrate-kms": migrate_to_kms, "rewrap-kms": rewrap_in_kms}
    if len(argv) == 1 and argv[0] in simple:
        simple[argv[0]]()
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
