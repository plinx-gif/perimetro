"""Operações de administração da instância (CLI do operador, não expostas na API)."""

from __future__ import annotations

import uuid

from perimetro.core.crypto import MasterKey
from perimetro.db.keys import create_tenant_key
from perimetro.db.session import Database


def create_organization(
    db: Database, master: MasterKey, name: str, admin_user_id: uuid.UUID
) -> uuid.UUID:
    """Cria a organização, a sua DEK e o primeiro administrador, numa só transação."""
    org_id = uuid.uuid4()
    with db.tenant(org_id, admin_user_id) as conn:
        conn.execute(
            "INSERT INTO perimetro.organizations (id, name) VALUES (%s, %s)", (org_id, name)
        )
        create_tenant_key(conn, master, org_id)
        conn.execute(
            "INSERT INTO perimetro.memberships (org_id, user_id, role) VALUES (%s, %s, 'admin')",
            (org_id, admin_user_id),
        )
        conn.execute(
            "INSERT INTO perimetro.audit_log (org_id, actor_user_id, action, target) "
            "VALUES (%s, %s, 'org.create', %s)",
            (org_id, admin_user_id, name[:512]),
        )
    return org_id


def add_member(db: Database, org_id: uuid.UUID, user_id: uuid.UUID, role: str) -> None:
    if role not in {"admin", "analyst", "viewer"}:
        raise ValueError("papel inválido")
    with db.tenant(org_id) as conn:
        conn.execute(
            "INSERT INTO perimetro.memberships (org_id, user_id, role) VALUES (%s, %s, %s)",
            (org_id, user_id, role),
        )
