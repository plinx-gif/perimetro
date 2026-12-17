"""Configuração por ficheiros de segredos e linha de comandos da BD."""

from __future__ import annotations

import base64
import os
import uuid
from pathlib import Path

import psycopg
import pytest

from perimetro.core.config import db_dsn
from perimetro.db import cli
from perimetro.db.bootstrap import bootstrap

from .conftest import DbEnv


def test_dsn_escapes_password_and_reads_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pw = tmp_path / "pw"
    pw.write_text("a b'c\\d=e\n")
    monkeypatch.setenv("PERIMETRO_DB_PASSWORD_FILE", str(pw))
    monkeypatch.setenv("PERIMETRO_DB_HOST", "db")
    info = psycopg.conninfo.conninfo_to_dict(db_dsn())
    assert info["password"] == "a b'c\\d=e"
    assert (info["host"], info["user"], info["dbname"]) == ("db", "perimetro_app", "perimetro")


def test_empty_secret_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pw = tmp_path / "pw"
    pw.write_text("\n")
    monkeypatch.setenv("PERIMETRO_DB_PASSWORD_FILE", str(pw))
    with pytest.raises(ValueError, match="segredo vazio"):
        db_dsn()


def test_cli_usage() -> None:
    assert cli.main([]) == 2
    assert cli.main(["create-org", "só-um"]) == 2
    assert cli.main(["add-member", "org", "iss", "sub"]) == 2


def test_cli_creates_org_and_adds_members(
    db_env: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kek = tmp_path / "kek"
    kek.write_text(base64.b64encode(os.urandom(32)).decode())
    kek.chmod(0o600)
    monkeypatch.setenv("PERIMETRO_KEK_FILE", str(kek))
    monkeypatch.setattr(cli, "db_dsn", lambda *a: db_env.app_dsn)
    issuer = "https://idp.cli.invalid"
    admin, viewer = f"admin-{uuid.uuid4()}", f"viewer-{uuid.uuid4()}"
    assert cli.main(["create-org", "Org da CLI", issuer, admin]) == 0
    org = capsys.readouterr().out.strip().splitlines()[-1]
    assert cli.main(["add-member", org, issuer, viewer, "viewer"]) == 0
    with psycopg.connect(db_env.owner_dsn) as conn:
        roles = conn.execute(
            "SELECT u.oidc_subject, m.role FROM perimetro.memberships m "
            "JOIN perimetro.users u ON u.id = m.user_id WHERE m.org_id = %s",
            (org,),
        ).fetchall()
    assert sorted(roles) == sorted([(admin, "admin"), (viewer, "viewer")])
    with pytest.raises(ValueError, match="papel"):
        cli.main(["add-member", org, issuer, "outro", "superadmin"])
    with pytest.raises(ValueError):
        cli.main(["add-member", "não-é-uuid", issuer, "outro", "viewer"])
    with pytest.raises(psycopg.errors.UniqueViolation):  # membro repetido
        cli.main(["add-member", org, issuer, viewer, "admin"])


def test_bootstrap_is_idempotent(db_env: DbEnv) -> None:
    # Nova execução sobre uma BD existente não falha (o db-init corre em cada arranque).
    # Usa as mesmas palavras-passe para não estragar as ligações dos outros testes.
    owner = psycopg.conninfo.conninfo_to_dict(db_env.owner_dsn)["password"]
    app = psycopg.conninfo.conninfo_to_dict(db_env.app_dsn)["password"]
    bff = psycopg.conninfo.conninfo_to_dict(db_env.bff_dsn)["password"]
    intel = psycopg.conninfo.conninfo_to_dict(db_env.intel_dsn)["password"]
    bootstrap(db_env.admin_dsn, db_env.dbname, str(owner), str(app), str(bff), str(intel))
    with psycopg.connect(db_env.app_dsn) as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("perimetro_app",)
    with psycopg.connect(db_env.intel_dsn) as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("perimetro_intel",)


def test_bootstrap_without_intel_secret_keeps_the_role_without_login(db_env: DbEnv) -> None:
    """Instalações anteriores à v1.2 não têm o segredo do intel: o papel existe (as
    migrações dão-lhe permissões) mas não aceita ligações."""
    owner = psycopg.conninfo.conninfo_to_dict(db_env.owner_dsn)["password"]
    app = psycopg.conninfo.conninfo_to_dict(db_env.app_dsn)["password"]
    bff = psycopg.conninfo.conninfo_to_dict(db_env.bff_dsn)["password"]
    intel = psycopg.conninfo.conninfo_to_dict(db_env.intel_dsn)["password"]
    try:
        bootstrap(db_env.admin_dsn, db_env.dbname, str(owner), str(app), str(bff))
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(db_env.intel_dsn).close()
    finally:
        bootstrap(db_env.admin_dsn, db_env.dbname, str(owner), str(app), str(bff), str(intel))
