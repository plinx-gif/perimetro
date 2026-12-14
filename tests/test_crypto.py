"""Cifra de envelope por tenant: unidade e integração com PostgreSQL."""

from __future__ import annotations

import base64
import os
import secrets
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest

from perimetro.core.crypto import (
    CryptoError,
    MasterKey,
    TenantCipher,
    load_master_key,
    wrap_new_dek,
)
from perimetro.db.admin import create_organization
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Database

from .conftest import DbEnv

MASTER = MasterKey("kek-1", secrets.token_bytes(32))
ORG_A = uuid.uuid4()
ORG_B = uuid.uuid4()


def _cipher(org: uuid.UUID, master: MasterKey = MASTER) -> TenantCipher:
    return TenantCipher.unwrap(master, org, wrap_new_dek(master, org))


def test_roundtrip_and_random_nonce() -> None:
    c = _cipher(ORG_A)
    row = uuid.uuid4()
    a = c.encrypt("findings.evidence", row, b"HTTP/1.1 200 OK")
    b = c.encrypt("findings.evidence", row, b"HTTP/1.1 200 OK")
    assert a != b
    assert c.decrypt("findings.evidence", row, a) == b"HTTP/1.1 200 OK"


def test_ciphertext_bound_to_row_field_and_tenant() -> None:
    c = _cipher(ORG_A)
    row = uuid.uuid4()
    blob = c.encrypt("findings.evidence", row, b"segredo")
    with pytest.raises(CryptoError):
        c.decrypt("findings.evidence", uuid.uuid4(), blob)
    with pytest.raises(CryptoError):
        c.decrypt("findings.outro", row, blob)
    with pytest.raises(CryptoError):
        _cipher(ORG_B).decrypt("findings.evidence", row, blob)


def test_tampering_is_detected() -> None:
    c = _cipher(ORG_A)
    row = uuid.uuid4()
    blob = bytearray(c.encrypt("f", row, b"segredo"))
    blob[-1] ^= 1
    with pytest.raises(CryptoError):
        c.decrypt("f", row, bytes(blob))
    for bad in (b"", b"\x02" + bytes(40), b"\x01short"):
        with pytest.raises(CryptoError):
            c.decrypt("f", row, bad)


def test_wrapped_dek_bound_to_org_and_kek() -> None:
    wrapped = wrap_new_dek(MASTER, ORG_A)
    with pytest.raises(CryptoError):
        TenantCipher.unwrap(MASTER, ORG_B, wrapped)
    with pytest.raises(CryptoError):
        TenantCipher.unwrap(MasterKey("kek-1", secrets.token_bytes(32)), ORG_A, wrapped)
    with pytest.raises(CryptoError):
        TenantCipher.unwrap(MasterKey("kek-2", MASTER.key), ORG_A, wrapped)


def test_keys_are_not_in_repr() -> None:
    assert MASTER.key.hex() not in repr(MASTER)
    assert "oculta" in repr(_cipher(ORG_A))


def test_master_key_validation() -> None:
    with pytest.raises(CryptoError):
        MasterKey("k", b"curta")
    with pytest.raises(CryptoError):
        MasterKey("Inválido!", bytes(32))


def test_load_master_key_checks_permissions(tmp_path: Path) -> None:
    path = tmp_path / "kek"
    path.write_text(base64.b64encode(MASTER.key).decode())
    os.chmod(path, 0o640)  # legível pelo grupo: tem de ser recusado
    with pytest.raises(CryptoError, match="legível"):
        load_master_key("kek-1", path)
    os.chmod(path, 0o600)
    assert load_master_key("kek-1", path).key == MASTER.key
    path.write_text("não é base64!")
    with pytest.raises(CryptoError):
        load_master_key("kek-1", path)


# --- Integração ---------------------------------------------------------------------


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=2)
    database.open()
    yield database
    database.close()


def test_evidence_is_not_stored_in_clear(db_env: DbEnv, db: Database) -> None:
    user = db.resolve_user("https://idp.example", "cifra", None)
    org = create_organization(db, MASTER, "Cifrada", user)
    secret = b"Authorization: Bearer token-do-cliente-123"
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, 'c.pt', %s) "
            "RETURNING id",
            (org, "t" * 32),
        ).fetchone()
        assert dom is not None
        asset = conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, 'www.c.pt', '192.0.2.10', 2) RETURNING id",
            (org, dom["id"]),
        ).fetchone()
        assert asset is not None
        svc = conn.execute(
            "INSERT INTO perimetro.services (org_id, asset_id, port, protocol) "
            "VALUES (%s, %s, 443, 'tcp') RETURNING id",
            (org, asset["id"]),
        ).fetchone()
        assert svc is not None
        finding_id = uuid.uuid4()
        cipher = tenant_cipher(conn, MASTER, org)
        conn.execute(
            "INSERT INTO perimetro.findings (id, org_id, service_id, dedup_key, rule, "
            "confidence, tier, score, evidence_enc) "
            "VALUES (%s, %s, %s, %s, 'exposure', 'detetado', 'P3', 40, %s)",
            (
                finding_id,
                org,
                svc["id"],
                "a" * 64,
                cipher.encrypt("findings.evidence", finding_id, secret),
            ),
        )
    # Leitura em bruto pelo dono (como num dump): só ciphertext.
    admin = psycopg.conninfo.make_conninfo(db_env.admin_dsn, dbname=db_env.dbname)
    with psycopg.connect(admin) as conn:
        raw = conn.execute(
            "SELECT evidence_enc FROM perimetro.findings WHERE id = %s", (finding_id,)
        ).fetchone()
        dek = conn.execute(
            "SELECT wrapped_dek FROM perimetro.tenant_keys WHERE org_id = %s", (org,)
        ).fetchone()
    assert raw is not None
    assert dek is not None
    assert secret not in raw[0]
    assert MASTER.key not in dek[0]
    with db.tenant(org) as conn:
        cipher = tenant_cipher(conn, MASTER, org)
        assert cipher.decrypt("findings.evidence", finding_id, raw[0]) == secret


def test_tenant_keys_are_isolated_and_immutable(db: Database) -> None:
    u = db.resolve_user("https://idp.example", "cifra-2", None)
    a = create_organization(db, MASTER, "KA", u)
    b = create_organization(db, MASTER, "KB", u)
    with db.tenant(a) as conn:
        assert conn.execute("SELECT org_id FROM perimetro.tenant_keys").fetchall() == [
            {"org_id": a}
        ]
        with pytest.raises(CryptoError):
            tenant_cipher(conn, MASTER, b)  # invisível pela RLS
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(a) as conn:
        conn.execute("UPDATE perimetro.tenant_keys SET kek_id = 'x'")
    with db.tenant(a) as conn, pytest.raises(CryptoError, match="outra KEK"):
        tenant_cipher(conn, MasterKey("kek-2", MASTER.key), a)
