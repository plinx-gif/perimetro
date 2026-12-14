"""Acesso às DEK por tenant. Corre sempre dentro de uma transação com contexto RLS."""

from __future__ import annotations

import uuid

from perimetro.core.crypto import CryptoError, MasterKey, TenantCipher, wrap_new_dek
from perimetro.db.session import Conn


def create_tenant_key(conn: Conn, master: MasterKey, org_id: uuid.UUID) -> None:
    conn.execute(
        "INSERT INTO perimetro.tenant_keys (org_id, kek_id, wrapped_dek) VALUES (%s, %s, %s)",
        (org_id, master.kek_id, wrap_new_dek(master, org_id)),
    )


def tenant_cipher(conn: Conn, master: MasterKey, org_id: uuid.UUID) -> TenantCipher:
    row = conn.execute(
        "SELECT kek_id, wrapped_dek FROM perimetro.tenant_keys WHERE org_id = %s", (org_id,)
    ).fetchone()
    if row is None:
        raise CryptoError("organização sem chave de dados")
    if row["kek_id"] != master.kek_id:
        raise CryptoError("DEK embrulhada por outra KEK (rotação pendente)")
    wrapped = row["wrapped_dek"]
    if not isinstance(wrapped, bytes):
        raise CryptoError("DEK inválida")
    return TenantCipher.unwrap(master, org_id, wrapped)
