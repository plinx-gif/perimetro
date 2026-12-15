"""Retenção de dados e rotação da KEK (fase 2, passo 2.6)."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest

from perimetro.core import manifest as m
from perimetro.core.crypto import CryptoError, MasterKey, TenantCipher, rewrap_dek, wrap_new_dek
from perimetro.db.keys import rotate_kek, tenant_cipher
from perimetro.db.session import Database
from perimetro.orchestrator.service import apply_retention

from .conftest import DbEnv
from .test_processor import MASTER, NUCLEI, Scan, _msg, _run, _scan

NEW = MasterKey("kek-2", secrets.token_bytes(32))


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _admin(db_env: DbEnv) -> psycopg.Connection[Any]:
    return psycopg.connect(db_env.admin_dsn, dbname=db_env.dbname, autocommit=True)


# --- Cifra --------------------------------------------------------------------------


def test_rewrap_keeps_the_same_dek() -> None:
    org = uuid.uuid4()
    wrapped = wrap_new_dek(MASTER, org)
    row = uuid.uuid4()
    blob = TenantCipher.unwrap(MASTER, org, wrapped).encrypt("evidence", row, b"prova")
    rewrapped = rewrap_dek(MASTER, NEW, org, wrapped)
    assert TenantCipher.unwrap(NEW, org, rewrapped).decrypt("evidence", row, blob) == b"prova"
    with pytest.raises(CryptoError):
        TenantCipher.unwrap(MASTER, org, rewrapped)  # a antiga já não abre
    with pytest.raises(CryptoError):
        rewrap_dek(NEW, MASTER, org, wrapped)  # KEK antiga errada
    with pytest.raises(CryptoError):
        rewrap_dek(MASTER, NEW, uuid.uuid4(), wrapped)  # DEK de outra organização


def test_previous_kek_rules() -> None:
    both = MasterKey(NEW.kek_id, NEW.key, previous=MASTER)
    assert both.for_id("kek-2") is both and both.for_id(MASTER.kek_id) is MASTER
    assert both.for_id("kek-9") is None
    assert "key=<oculta>" in repr(both) and NEW.key.hex() not in repr(both)
    with pytest.raises(CryptoError):
        MasterKey("kek-2", NEW.key, previous=MasterKey("kek-2", MASTER.key))
    with pytest.raises(CryptoError):
        MasterKey("kek-3", NEW.key, previous=both)  # só uma geração para trás


# --- Rotação com a BD ---------------------------------------------------------------


def _evidence(db: Database, scan: Scan, master: MasterKey) -> list[bytes]:
    with db.tenant(scan.org) as conn:
        cipher = tenant_cipher(conn, master, scan.org)
        rows = conn.execute(
            "SELECT id, evidence_enc FROM perimetro.findings WHERE evidence_enc IS NOT NULL"
        ).fetchall()
        return [cipher.decrypt("evidence", r["id"], bytes(r["evidence_enc"])) for r in rows]


def test_rotation_rewraps_every_org_and_is_repeatable(db: Database, db_env: DbEnv) -> None:
    scans = [_scan(db, tools=(m.Tool.NUCLEI,)) for _ in range(2)]
    for s in scans:
        assert _run(db, _msg(s, m.Tool.NUCLEI, NUCLEI)) == "ok"
    before = [_evidence(db, s, MASTER) for s in scans]
    assert all(before)

    # Durante a rotação o processador abre as duas gerações.
    transition = MasterKey(NEW.kek_id, NEW.key, previous=MASTER)
    assert _evidence(db, scans[0], transition) == before[0]

    # A BD de testes é partilhada com outros módulos, cada um com a sua KEK de teste:
    # as organizações deles saem da rotação durante este teste (numa instalação real há
    # uma só KEK).
    mine = [s.org for s in scans]
    with _admin(db_env) as admin:
        admin.execute(
            "UPDATE perimetro.tenant_keys SET kek_id = 'outros-testes' "
            "WHERE kek_id = %s AND org_id <> ALL(%s)",
            (MASTER.kek_id, mine),
        )
    try:
        _rotate_and_check(db, db_env, scans, before, transition)
    finally:
        with _admin(db_env) as admin:
            admin.execute(
                "UPDATE perimetro.tenant_keys SET kek_id = %s WHERE kek_id = 'outros-testes'",
                (MASTER.kek_id,),
            )


def _rotate_and_check(
    db: Database,
    db_env: DbEnv,
    scans: list[Scan],
    before: list[list[bytes]],
    transition: MasterKey,
) -> None:
    total = (len(scans),)
    assert rotate_kek(db_env.owner_dsn, MASTER, NEW) == total[0]
    assert rotate_kek(db_env.owner_dsn, MASTER, NEW) == 0  # nada por fazer
    for s, ev in zip(scans, before, strict=True):
        assert _evidence(db, s, NEW) == ev
        assert _evidence(db, s, transition) == ev
        with db.tenant(s.org) as conn, pytest.raises(CryptoError, match="outra KEK"):
            tenant_cipher(conn, MASTER, s.org)
    with _admin(db_env) as admin:
        left = admin.execute(
            "SELECT count(*) FROM perimetro.tenant_keys WHERE kek_id = %s", (MASTER.kek_id,)
        ).fetchone()
    assert left == (0,)
    # Volta à KEK original para não afetar os outros testes do módulo.
    assert rotate_kek(db_env.owner_dsn, NEW, MASTER) == total[0]
    with pytest.raises(CryptoError):
        rotate_kek(db_env.owner_dsn, MASTER, MasterKey(MASTER.kek_id, NEW.key))


def test_application_still_cannot_touch_tenant_keys(db: Database) -> None:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(scan.org) as conn:
        conn.execute("UPDATE perimetro.tenant_keys SET kek_id = 'kek-2'")


# --- Retenção -----------------------------------------------------------------------


def _age_findings(db_env: DbEnv, scan: Scan, days: int) -> None:
    with _admin(db_env) as admin:
        admin.execute(
            "UPDATE perimetro.findings SET last_seen = now() - make_interval(days => %s) "
            "WHERE org_id = %s",
            (days, scan.org),
        )


def _with_evidence(db: Database, scan: Scan) -> int:
    with db.tenant(scan.org) as conn:
        row = conn.execute(
            "SELECT count(*) AS n FROM perimetro.findings WHERE evidence_enc IS NOT NULL"
        ).fetchone()
    return int(str(row["n"])) if row else -1


def _scanned(db: Database) -> Scan:
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    assert _run(db, _msg(scan, m.Tool.NUCLEI, NUCLEI)) == "ok"
    assert _with_evidence(db, scan) == 2
    return scan


def test_evidence_is_erased_after_the_retention_period(db: Database, db_env: DbEnv) -> None:
    old, recent = _scanned(db), _scanned(db)
    _age_findings(db_env, old, 91)
    _age_findings(db_env, recent, 89)
    counts = apply_retention(db)
    assert counts["provas"] >= 2
    assert _with_evidence(db, old) == 0
    assert _with_evidence(db, recent) == 2
    # O achado continua, com o histórico; só a prova desaparece.
    with db.tenant(old.org) as conn:
        row = conn.execute("SELECT count(*) AS n FROM perimetro.findings").fetchone()
    assert row == {"n": 2}


def test_retention_never_goes_below_30_days(db: Database, db_env: DbEnv) -> None:
    young, older = _scanned(db), _scanned(db)
    _age_findings(db_env, young, 20)
    _age_findings(db_env, older, 40)
    apply_retention(db, days=1)  # pedido abusivo: a BD sobe para 30
    assert _with_evidence(db, young) == 2
    assert _with_evidence(db, older) == 0


def test_owner_cannot_erase_recent_evidence_directly(db: Database, db_env: DbEnv) -> None:
    scan = _scanned(db)
    with psycopg.connect(db_env.owner_dsn, autocommit=True) as owner:
        cur = owner.execute(
            "UPDATE perimetro.findings SET evidence_enc = NULL WHERE org_id = %s", (scan.org,)
        )
        assert cur.rowcount == 0
    assert _with_evidence(db, scan) == 2


def test_old_finished_alert_deliveries_are_deleted(db: Database, db_env: DbEnv) -> None:
    scan = _scanned(db)
    with db.tenant(scan.org) as conn:
        user = conn.execute(
            "SELECT requested_by FROM perimetro.scan_jobs WHERE id = %s", (scan.job,)
        ).fetchone()
        assert user is not None
        ids = {}
        for status in ("enviado", "falhou", "pendente", "recente"):
            channel = conn.execute(
                "INSERT INTO perimetro.alert_channels (org_id, kind, target, created_by) "
                "VALUES (%s, 'email', %s, %s) RETURNING id",
                (scan.org, f"{status}@exemplo.pt", user["requested_by"]),
            ).fetchone()
            assert channel is not None
            row = conn.execute(
                "INSERT INTO perimetro.alert_deliveries (org_id, channel_id, job_id, status) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (
                    scan.org,
                    channel["id"],
                    scan.job,
                    "enviado" if status == "recente" else status,
                ),
            ).fetchone()
            assert row is not None
            ids[status] = row["id"]
    with _admin(db_env) as admin:
        admin.execute(
            "UPDATE perimetro.alert_deliveries SET created_at = now() - interval '100 days' "
            "WHERE id = ANY(%s)",
            ([ids["enviado"], ids["falhou"], ids["pendente"]],),
        )
    apply_retention(db)
    with db.tenant(scan.org) as conn:
        left = {r["id"] for r in conn.execute("SELECT id FROM perimetro.alert_deliveries")}
    assert left == {ids["pendente"], ids["recente"]}
