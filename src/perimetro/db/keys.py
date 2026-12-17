"""Acesso às DEK por tenant. Corre sempre dentro de uma transação com contexto RLS."""

from __future__ import annotations

import uuid

import psycopg
from psycopg.rows import dict_row

from perimetro.core.crypto import CryptoError, Kek, TenantCipher, rewrap_dek, wrap_new_dek
from perimetro.core.vault import VaultTransit
from perimetro.db.session import Conn


def create_tenant_key(conn: Conn, master: Kek, org_id: uuid.UUID) -> None:
    conn.execute(
        "INSERT INTO perimetro.tenant_keys (org_id, kek_id, wrapped_dek) VALUES (%s, %s, %s)",
        (org_id, master.kek_id, wrap_new_dek(master, org_id)),
    )


def tenant_cipher(conn: Conn, master: Kek, org_id: uuid.UUID) -> TenantCipher:
    row = conn.execute(
        "SELECT kek_id, wrapped_dek FROM perimetro.tenant_keys WHERE org_id = %s", (org_id,)
    ).fetchone()
    if row is None:
        raise CryptoError("organização sem chave de dados")
    key = master.for_id(row["kek_id"])
    if key is None:
        raise CryptoError("DEK embrulhada por outra KEK (rotação pendente)")
    wrapped = row["wrapped_dek"]
    if not isinstance(wrapped, bytes):
        raise CryptoError("DEK inválida")
    return TenantCipher.unwrap(key, org_id, wrapped)


def rotate_kek(owner_dsn: str, old: Kek, new: Kek) -> int:
    """Re-embrulha com ``new`` todas as DEK embrulhadas por ``old``. Corre como
    perimetro_owner (políticas owner_kek_*), uma organização por transação, com a linha
    bloqueada e só se ainda estiver na KEK antiga: pode ser repetida e interrompida."""
    if old.kek_id == new.kek_id:
        raise CryptoError("a KEK nova tem de ter outro kek_id")
    done = 0
    with psycopg.connect(owner_dsn, row_factory=dict_row) as conn:
        orgs = [
            r["org_id"]
            for r in conn.execute(
                "SELECT org_id FROM perimetro.tenant_keys WHERE kek_id = %s ORDER BY org_id",
                (old.kek_id,),
            ).fetchall()
        ]
        conn.commit()
        for org in orgs:
            with conn.transaction():
                row = conn.execute(
                    "SELECT wrapped_dek FROM perimetro.tenant_keys "
                    "WHERE org_id = %s AND kek_id = %s FOR UPDATE",
                    (org, old.kek_id),
                ).fetchone()
                if row is None:
                    continue  # já rodada por outra execução
                blob = rewrap_dek(old, new, uuid.UUID(str(org)), bytes(row["wrapped_dek"]))
                conn.execute(
                    "UPDATE perimetro.tenant_keys SET kek_id = %s, wrapped_dek = %s "
                    "WHERE org_id = %s AND kek_id = %s",
                    (new.kek_id, blob, org, old.kek_id),
                )
                done += 1
    return done


def rewrap_kms(owner_dsn: str, kms: VaultTransit) -> int:
    """Depois de rodar a chave no KMS: passa cada DEK para a versão nova, sem a tirar do
    KMS. Corre como perimetro_owner, uma organização por transação; repetível."""
    done = 0
    with psycopg.connect(owner_dsn, row_factory=dict_row) as conn:
        orgs = [
            r["org_id"]
            for r in conn.execute(
                "SELECT org_id FROM perimetro.tenant_keys WHERE kek_id = %s ORDER BY org_id",
                (kms.kek_id,),
            ).fetchall()
        ]
        conn.commit()
        for org in orgs:
            with conn.transaction():
                row = conn.execute(
                    "SELECT wrapped_dek FROM perimetro.tenant_keys "
                    "WHERE org_id = %s AND kek_id = %s FOR UPDATE",
                    (org, kms.kek_id),
                ).fetchone()
                if row is None:
                    continue
                old = bytes(row["wrapped_dek"])
                new = kms.rewrap(old, uuid.UUID(str(org)))
                if kms.version(new) <= kms.version(old):
                    continue  # já estava na versão mais recente
                conn.execute(
                    "UPDATE perimetro.tenant_keys SET wrapped_dek = %s "
                    "WHERE org_id = %s AND kek_id = %s",
                    (new, org, kms.kek_id),
                )
                done += 1
    return done
