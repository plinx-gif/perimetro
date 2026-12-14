"""Isolamento entre tenants com RLS forçada, contra um PostgreSQL real."""

from __future__ import annotations

import secrets
import threading
import uuid
from collections.abc import Iterator

import psycopg
import pytest

from perimetro.db.migrate import migrate
from perimetro.db.safety import assert_safe, problems
from perimetro.db.session import Database

from .conftest import DbEnv


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _new_org(db: Database, name: str) -> uuid.UUID:
    org = uuid.uuid4()
    with db.tenant(org) as conn:
        conn.execute("INSERT INTO perimetro.organizations (id, name) VALUES (%s, %s)", (org, name))
    return org


def _new_domain(db: Database, org: uuid.UUID, name: str) -> uuid.UUID:
    with db.tenant(org) as conn:
        row = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, %s, %s) RETURNING id",
            (org, name, secrets.token_hex(16)),
        ).fetchone()
    assert row is not None
    value = row["id"]
    assert isinstance(value, uuid.UUID)
    return value


@pytest.fixture(scope="module")
def two_orgs(db: Database) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    a = _new_org(db, "A")
    b = _new_org(db, "B")
    da = _new_domain(db, a, "a-example.pt")
    db_ = _new_domain(db, b, "b-example.pt")
    return a, b, da, db_


def test_app_role_is_safe(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.app_dsn) as conn:
        assert problems(conn) == []


def test_admin_role_is_rejected(db_env: DbEnv) -> None:
    dsn = psycopg.conninfo.make_conninfo(db_env.admin_dsn, dbname=db_env.dbname)
    with psycopg.connect(dsn) as conn, pytest.raises(RuntimeError, match="privilégios elevados"):
        assert_safe(conn)


def test_owner_role_is_rejected(db_env: DbEnv) -> None:
    with psycopg.connect(db_env.owner_dsn) as conn:
        assert any("dono de tabelas" in p for p in problems(conn))


def test_migrate_is_idempotent(db_env: DbEnv) -> None:
    assert migrate(db_env.owner_dsn) == []


def test_tenant_sees_only_own_rows(db: Database, two_orgs: tuple[uuid.UUID, ...]) -> None:
    a, b, da, _ = two_orgs
    with db.tenant(a) as conn:
        ids = {r["id"] for r in conn.execute("SELECT id FROM perimetro.domains").fetchall()}
        orgs = {r["id"] for r in conn.execute("SELECT id FROM perimetro.organizations")}
    assert ids == {da}
    assert orgs == {a}
    with db.tenant(b) as conn:
        assert (
            conn.execute("SELECT id FROM perimetro.domains WHERE id = %s", (da,)).fetchall() == []
        )


def test_without_context_nothing_is_visible(db_env: DbEnv, two_orgs: tuple[uuid.UUID, ...]) -> None:
    with psycopg.connect(db_env.app_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM perimetro.domains").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM perimetro.organizations").fetchone() == (0,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, 'x.pt', %s)",
                (two_orgs[0], "t" * 32),
            )


def test_with_check_blocks_insert_into_other_tenant(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a, b, _, _ = two_orgs
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(a) as conn:
        conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token) VALUES (%s, 'evil.pt', %s)",
            (b, "t" * 32),
        )


def test_with_check_blocks_moving_row_to_other_tenant(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a, b, da, _ = two_orgs
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(a) as conn:
        conn.execute("UPDATE perimetro.domains SET org_id = %s WHERE id = %s", (b, da))


def test_update_and_delete_of_other_tenant_affect_nothing(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a, _, _, db_ = two_orgs
    with db.tenant(a) as conn:
        assert (
            conn.execute(
                "UPDATE perimetro.domains SET status = 'revoked' WHERE id = %s", (db_,)
            ).rowcount
            == 0
        )
        assert conn.execute("DELETE FROM perimetro.domains WHERE id = %s", (db_,)).rowcount == 0


def test_composite_fk_blocks_cross_tenant_reference(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a, _, _, db_ = two_orgs
    # Um ativo de A a apontar para um domínio de B: a FK (org_id, domain_id) falha.
    with pytest.raises(psycopg.errors.ForeignKeyViolation), db.tenant(a) as conn:
        conn.execute(
            "INSERT INTO perimetro.assets (org_id, domain_id, hostname, ip, auth_state) "
            "VALUES (%s, %s, 'www.b-example.pt', '192.0.2.1', 0)",
            (a, db_),
        )


def test_context_does_not_leak_between_transactions(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a = two_orgs[0]
    with db.tenant(a) as conn:
        assert conn.execute("SELECT perimetro.current_org() AS o").fetchone() == {"o": a}
    for _ in range(8):  # reutiliza ligações do pool
        with db.identity() as conn:
            assert conn.execute("SELECT perimetro.current_org() AS o").fetchone() == {"o": None}


def test_session_level_set_is_reset_by_pool(db: Database, two_orgs: tuple[uuid.UUID, ...]) -> None:
    a = two_orgs[0]
    with db.identity() as conn:
        conn.execute("SELECT set_config('app.org_id', %s, false)", (str(a),))
    for _ in range(8):
        with db.identity() as conn:
            assert conn.execute("SELECT perimetro.current_org() AS o").fetchone() == {"o": None}


def test_concurrent_tenants_stay_isolated(db: Database, two_orgs: tuple[uuid.UUID, ...]) -> None:
    a, b, da, db_ = two_orgs
    expected = {a: {da}, b: {db_}}
    errors: list[str] = []

    def worker(org: uuid.UUID) -> None:
        for _ in range(25):
            with db.tenant(org) as conn:
                got = {r["id"] for r in conn.execute("SELECT id FROM perimetro.domains")}
            if got != expected[org]:
                errors.append(f"{org}: {got}")

    threads = [threading.Thread(target=worker, args=(o,)) for o in (a, b, a, b, a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_audit_log_is_append_only(db: Database, two_orgs: tuple[uuid.UUID, ...]) -> None:
    a = two_orgs[0]
    with db.tenant(a) as conn:
        conn.execute("INSERT INTO perimetro.audit_log (org_id, action) VALUES (%s, 'teste')", (a,))
    for stmt in ("UPDATE perimetro.audit_log SET action = 'x'", "DELETE FROM perimetro.audit_log"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant(a) as conn:
            conn.execute(stmt)


def test_owner_is_subject_to_forced_rls(db_env: DbEnv, two_orgs: tuple[uuid.UUID, ...]) -> None:
    with psycopg.connect(db_env.owner_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM perimetro.domains").fetchone() == (0,)


def test_app_cannot_write_users_directly(db: Database, two_orgs: tuple[uuid.UUID, ...]) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.identity() as conn:
        conn.execute(
            "INSERT INTO perimetro.users (oidc_issuer, oidc_subject) VALUES ('https://x', 's')"
        )


def test_resolve_user_is_stable_and_users_are_scoped(
    db: Database, two_orgs: tuple[uuid.UUID, ...]
) -> None:
    a, b, _, _ = two_orgs
    u1 = db.resolve_user("https://idp.example", "sub-1", "u1@example.pt")
    assert db.resolve_user("https://idp.example", "sub-1", "u1@example.pt") == u1
    u2 = db.resolve_user("https://idp.example", "sub-2", None)
    assert u1 != u2
    with db.tenant(a) as conn:
        conn.execute(
            "INSERT INTO perimetro.memberships (org_id, user_id, role) VALUES (%s, %s, 'admin')",
            (a, u1),
        )
    with db.tenant(b, user_id=u2) as conn:
        visible = {r["id"] for r in conn.execute("SELECT id FROM perimetro.users")}
    # Em B, u2 só se vê a si próprio; u1 (membro de A) fica invisível.
    assert visible == {u2}
    with db.tenant(a) as conn:
        assert {r["id"] for r in conn.execute("SELECT id FROM perimetro.users")} == {u1}


def test_resolve_user_rejects_empty_subject(db: Database) -> None:
    with pytest.raises(psycopg.errors.RaiseException):
        db.resolve_user("https://idp.example", "", None)


def test_tenant_requires_uuid(db: Database) -> None:
    with pytest.raises(TypeError), db.tenant("not-a-uuid"):  # type: ignore[arg-type]
        pass
