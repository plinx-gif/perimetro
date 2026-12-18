"""KEK num KMS: motor Transit do OpenBao/Vault (fase 5, passo 5.4, ADR 0041).

Os testes usam um Transit falso, em memória, com as mesmas regras do verdadeiro (chave
derivada pelo contexto, versões, rewrap, token). Com ``PERIMETRO_TEST_KMS_ADDR`` (OpenBao
em modo dev, como no CI) correm também contra o servidor real.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from perimetro.core import manifest as m
from perimetro.core.crypto import (
    CryptoError,
    KmsUnavailableError,
    MasterKey,
    TenantCipher,
    rewrap_dek,
    wrap_new_dek,
)
from perimetro.core.vault import VaultTransit, kek_from_env
from perimetro.db.keys import rewrap_kms, rotate_kek, tenant_cipher
from perimetro.db.session import Database
from perimetro.processor.process import process_result

from .conftest import DbEnv
from .test_processor import KEYRING, NUCLEI, FakeIntel, _msg, _scan

TOKEN = "s.token-de-teste"


class FakeTransit:
    """Transit em memória: aes256-gcm96 derivada por contexto, com versões."""

    def __init__(self) -> None:
        self.versions = [secrets.token_bytes(32)]
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail: int | None = None

    def rotate(self) -> None:
        self.versions.append(secrets.token_bytes(32))

    def _key(self, version: int, context: str) -> bytes:
        return hashlib.sha256(self.versions[version - 1] + base64.b64decode(context)).digest()

    def _seal(self, plain: bytes, context: str) -> str:
        v = len(self.versions)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._key(v, context)).encrypt(nonce, plain, None)
        return f"vault:v{v}:" + base64.b64encode(nonce + ct).decode()

    def _open(self, text: str, context: str) -> bytes:
        _, ver, body = text.split(":", 2)
        raw = base64.b64decode(body)
        return AESGCM(self._key(int(ver[1:]), context)).decrypt(raw[:12], raw[12:], None)

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        op = request.url.path.split("/")[3]
        self.calls.append((op, body))
        if self.fail is not None:
            return httpx.Response(self.fail)
        if request.headers.get("x-vault-token") != TOKEN:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if request.url.path.split("/")[-1] != "perimetro" or "context" not in body:
            return httpx.Response(400, json={"errors": ["bad request"]})
        try:
            if op == "encrypt":
                plain = base64.b64decode(body["plaintext"])
                data = {"ciphertext": self._seal(plain, body["context"])}
            elif op == "decrypt":
                plain = self._open(body["ciphertext"], body["context"])
                data = {"plaintext": base64.b64encode(plain).decode()}
            elif op == "rewrap":
                plain = self._open(body["ciphertext"], body["context"])
                data = {"ciphertext": self._seal(plain, body["context"])}
            else:
                return httpx.Response(404)
        except Exception:  # noqa: BLE001 - o Transit responde 400 a ciphertext inválido
            return httpx.Response(400, json={"errors": ["cipher: message authentication failed"]})
        return httpx.Response(200, json={"data": data})


@pytest.fixture
def token(tmp_path: Path) -> Path:
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    return path


def _kms(fake: FakeTransit, token: Path, **kw: Any) -> VaultTransit:
    return VaultTransit(
        kek_id=kw.pop("kek_id", "kms-teste"),
        addr="https://kms.exemplo.pt:8200",
        key_name="perimetro",
        token_file=token,
        transport=httpx.MockTransport(fake.handler),
        **kw,
    )


def test_wrap_unwrap_and_org_binding(token: Path) -> None:
    fake = FakeTransit()
    kms = _kms(fake, token)
    org, other = uuid.uuid4(), uuid.uuid4()
    blob = wrap_new_dek(kms, org)
    assert blob[:1] == b"\x02" and blob[1:].startswith(b"vault:v1:")
    cipher = TenantCipher.unwrap(kms, org, blob)
    assert cipher.decrypt("t.c", org, cipher.encrypt("t.c", org, b"prova")) == b"prova"
    # Contexto = organização: a DEK copiada para outra organização não abre.
    with pytest.raises(CryptoError) as err:
        kms.unwrap(blob, other)
    assert not isinstance(err.value, KmsUnavailableError)
    # A DEK em claro nunca vai na resposta guardada; o pedido leva o contexto da org.
    op, body = fake.calls[0]
    assert (
        op == "encrypt" and base64.b64decode(body["context"]) == f"perimetro-dek|v1|{org}".encode()
    )


def test_tampering_and_format_errors(token: Path) -> None:
    kms = _kms(FakeTransit(), token)
    org = uuid.uuid4()
    blob = wrap_new_dek(kms, org)
    for bad in (
        blob[:-3] + b"AAA",
        b"\x01" + blob[1:],
        b"\x02vault:v1:not base64!",
        b"\x02" + b"\xff" * 30,
        b"\x02vault:v1:" + b"A" * 600,
    ):
        with pytest.raises(CryptoError):
            kms.unwrap(bad, org)
    # Uma DEK local não passa pelo KMS, e vice-versa.
    local = MasterKey("kek-1", secrets.token_bytes(32))
    with pytest.raises(CryptoError):
        local.unwrap(blob, org)


@pytest.mark.parametrize("status", [500, 502, 503, 429])
def test_server_errors_are_retryable(token: Path, status: int) -> None:
    fake = FakeTransit()
    kms = _kms(fake, token)
    fake.fail = status
    with pytest.raises(KmsUnavailableError, match=str(status)):
        wrap_new_dek(kms, uuid.uuid4())


def test_bad_token_and_network_errors(token: Path, tmp_path: Path) -> None:
    org = uuid.uuid4()
    with pytest.raises(KmsUnavailableError):
        wrap_new_dek(_kms(FakeTransit(), tmp_path / "nao-existe"), org)
    empty = tmp_path / "vazio"
    empty.write_text("\n")
    with pytest.raises(KmsUnavailableError):
        wrap_new_dek(_kms(FakeTransit(), empty), org)
    wrong = tmp_path / "errado"
    wrong.write_text("s.outro")
    with pytest.raises(CryptoError, match="403") as err:
        wrap_new_dek(_kms(FakeTransit(), wrong), org)
    assert not isinstance(err.value, KmsUnavailableError)

    def boom(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("sem rede")

    down = VaultTransit(
        "kms-teste",
        "https://kms.exemplo.pt",
        "perimetro",
        token,
        transport=httpx.MockTransport(boom),
    )
    with pytest.raises(KmsUnavailableError, match="ConnectError"):
        wrap_new_dek(down, org)


def test_configuration_is_strict(token: Path) -> None:
    for addr in ("http://kms:8200", "https://kms:8200/v1", "https://u:p@kms", "ftp://kms"):
        with pytest.raises(CryptoError):
            VaultTransit("kms-1", addr, "perimetro", token)
    VaultTransit("kms-1", "http://kms:8200", "perimetro", token, allow_http=True)
    for key in ("../x", "Perimetro", ""):
        with pytest.raises(CryptoError):
            VaultTransit("kms-1", "https://kms", key, token)
    kms = VaultTransit("kms-1", "https://kms", "perimetro", token)
    assert TOKEN not in repr(kms) and "oculto" in repr(kms)


def test_rewrap_after_rotation_keeps_the_same_dek(token: Path) -> None:
    fake = FakeTransit()
    kms = _kms(fake, token)
    org = uuid.uuid4()
    blob = wrap_new_dek(kms, org)
    dek = kms.unwrap(blob, org)
    fake.rotate()
    assert kms.unwrap(blob, org) == dek  # versões antigas continuam a abrir
    new = kms.rewrap(blob, org)
    assert kms.version(blob) == 1 and kms.version(new) == 2
    assert kms.unwrap(new, org) == dek


def test_local_to_kms_rewrap_is_verified(token: Path) -> None:
    local = MasterKey("kek-1", secrets.token_bytes(32))
    kms = _kms(FakeTransit(), token, previous=local)
    org = uuid.uuid4()
    old = wrap_new_dek(local, org)
    new = rewrap_dek(local, kms, org, old)
    assert kms.unwrap(new, org) == local.unwrap(old, org)
    assert kms.for_id("kek-1") is local and kms.for_id("kms-teste") is kms
    assert kms.for_id("kek-9") is None


def test_kek_from_env(token: Path, tmp_path: Path) -> None:
    kek = tmp_path / "kek"
    kek.write_text(base64.b64encode(secrets.token_bytes(32)).decode())
    kek.chmod(0o600)
    local = kek_from_env({"PERIMETRO_KEK_FILE": str(kek)})
    assert isinstance(local, MasterKey) and local.kek_id == "kek-1"
    env = {
        "PERIMETRO_KMS_ADDR": "https://kms.exemplo.pt:8200",
        "PERIMETRO_KMS_TOKEN_FILE": str(token),
        "PERIMETRO_KEK_PREVIOUS_FILE": str(kek),
        "PERIMETRO_KEK_PREVIOUS_ID": "kek-1",
    }
    kms = kek_from_env(env)
    assert isinstance(kms, VaultTransit) and kms.kek_id == "kms-1"
    assert kms.previous is not None and kms.previous.kek_id == "kek-1"
    # http só no laboratório, com as duas variáveis.
    lab = {**env, "PERIMETRO_KMS_ADDR": "http://kms:8200"}
    with pytest.raises(CryptoError):
        kek_from_env(lab)
    assert isinstance(
        kek_from_env({**lab, "PERIMETRO_ALLOW_LAB": "1", "PERIMETRO_KMS_ALLOW_HTTP": "1"}),
        VaultTransit,
    )


# --- Com a BD real ------------------------------------------------------------------


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _admin(db_env: DbEnv) -> psycopg.Connection[Any]:
    return psycopg.connect(db_env.admin_dsn, dbname=db_env.dbname, autocommit=True)


def test_migration_to_kms_then_key_rotation(db: Database, db_env: DbEnv, token: Path) -> None:
    from .test_processor import MASTER

    fake = FakeTransit()
    kms = _kms(fake, token, kek_id="kms-mig")
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    assert (
        process_result(
            db, KEYRING, MASTER, _msg(scan, m.Tool.NUCLEI, NUCLEI), intel=FakeIntel()
        ).status
        == "ok"
    )
    with db.tenant(scan.org) as conn:
        rows = conn.execute(
            "SELECT id, evidence_enc FROM perimetro.findings WHERE evidence_enc IS NOT NULL"
        ).fetchall()
        before = [
            tenant_cipher(conn, MASTER, scan.org).decrypt(
                "evidence", r["id"], bytes(r["evidence_enc"])
            )
            for r in rows
        ]
    assert before
    # Só esta organização muda de KEK (a BD de testes é partilhada): kek_id próprio.
    local = MasterKey("kek-mig", MASTER.key)
    with _admin(db_env) as admin:
        admin.execute(
            "UPDATE perimetro.tenant_keys SET kek_id = 'kek-mig' WHERE org_id = %s", (scan.org,)
        )
    # Ver o wrapped_dek: a AAD da KEK local inclui o kek_id; re-embrulhar com o novo id.
    with _admin(db_env) as admin:
        wrapped = admin.execute(
            "SELECT wrapped_dek FROM perimetro.tenant_keys WHERE org_id = %s", (scan.org,)
        ).fetchone()
        assert wrapped is not None
        admin.execute(
            "UPDATE perimetro.tenant_keys SET wrapped_dek = %s WHERE org_id = %s",
            (rewrap_dek(MASTER, local, scan.org, bytes(wrapped[0])), scan.org),
        )
    assert rotate_kek(db_env.owner_dsn, local, kms) == 1
    assert rotate_kek(db_env.owner_dsn, local, kms) == 0  # repetível
    with db.tenant(scan.org) as conn:
        cipher = tenant_cipher(conn, kms, scan.org)
        after = [cipher.decrypt("evidence", r["id"], bytes(r["evidence_enc"])) for r in rows]
    assert after == before  # as provas não foram reescritas
    # Rodar a chave no KMS e passar as DEK para a versão nova.
    fake.rotate()
    assert rewrap_kms(db_env.owner_dsn, kms) == 1
    assert rewrap_kms(db_env.owner_dsn, kms) == 0
    with _admin(db_env) as admin:
        stored = admin.execute(
            "SELECT wrapped_dek FROM perimetro.tenant_keys WHERE org_id = %s", (scan.org,)
        ).fetchone()
    assert stored is not None and bytes(stored[0]).startswith(b"\x02vault:v2:")
    # Provas novas continuam a ser cifradas e abertas com a DEK que está no KMS.
    with db.tenant(scan.org) as conn:
        cipher = tenant_cipher(conn, kms, scan.org)
    assert cipher.decrypt("evidence", scan.job, cipher.encrypt("evidence", scan.job, b"x")) == b"x"


def test_db_refuses_malformed_wrapped_keys(db_env: DbEnv) -> None:
    with _admin(db_env) as admin:
        org = admin.execute("SELECT org_id FROM perimetro.tenant_keys LIMIT 1").fetchone()
        assert org is not None
        for bad in (b"\x03" + b"x" * 60, b"\x01" + b"x" * 70, b"\x02" + b"x" * 600):
            with pytest.raises(psycopg.errors.CheckViolation):
                admin.execute(
                    "UPDATE perimetro.tenant_keys SET wrapped_dek = %s WHERE org_id = %s",
                    (bad, org[0]),
                )


def test_processor_retries_when_the_kms_is_down(db: Database, db_env: DbEnv, token: Path) -> None:
    from perimetro.processor.service import handle_message

    fake = FakeTransit()
    kms = _kms(fake, token)
    scan = _scan(db, tools=(m.Tool.NUCLEI,))
    with _admin(db_env) as admin:  # a DEK desta organização passa a estar no KMS
        admin.execute(
            "UPDATE perimetro.tenant_keys SET kek_id = %s, wrapped_dek = %s WHERE org_id = %s",
            (kms.kek_id, wrap_new_dek(kms, scan.org), scan.org),
        )
    fake.fail = 503
    raw = _msg(scan, m.Tool.NUCLEI, NUCLEI).model_dump_json().encode()
    waits: list[int] = []
    assert handle_message(db, KEYRING, kms, raw, sleep=waits.append) == "adiado"
    assert waits == [2, 4, 8]
    # O KMS volta: a mesma mensagem é processada (o passo não ficou gravado).
    fake.fail = None
    assert handle_message(db, KEYRING, kms, raw, sleep=waits.append) == "ok"


# --- Contra um OpenBao real (CI) ----------------------------------------------------


@pytest.mark.skipif(not os.environ.get("PERIMETRO_TEST_KMS_ADDR"), reason="sem OpenBao de teste")
def test_real_openbao_transit(tmp_path: Path) -> None:
    addr = os.environ["PERIMETRO_TEST_KMS_ADDR"]
    root = os.environ["PERIMETRO_TEST_KMS_TOKEN"]
    headers = {"X-Vault-Token": root}
    with httpx.Client(base_url=addr, headers=headers, trust_env=False, timeout=10) as http:
        http.post("/v1/sys/mounts/transit", json={"type": "transit"})  # 400 se já existe
        name = f"perimetro{secrets.token_hex(4)}"
        r = http.post(f"/v1/transit/keys/{name}", json={"derived": True, "type": "aes256-gcm96"})
        assert r.status_code in (200, 204), r.text
        token = tmp_path / "token"
        token.write_text(root)
        kms = VaultTransit("kms-real", addr, name, token, allow_http=addr.startswith("http:"))
        org = uuid.uuid4()
        blob = wrap_new_dek(kms, org)
        dek = kms.unwrap(blob, org)
        with pytest.raises(CryptoError):
            kms.unwrap(blob, uuid.uuid4())
        assert http.post(f"/v1/transit/keys/{name}/rotate").status_code in (200, 204)
        new = kms.rewrap(blob, org)
        assert kms.version(new) == 2 and kms.unwrap(new, org) == dek
