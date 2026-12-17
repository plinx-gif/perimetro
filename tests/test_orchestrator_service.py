"""Serviço do orquestrador contra um PostgreSQL real e um broker simulado."""

from __future__ import annotations

import ipaddress
import json
import secrets
import uuid
from collections.abc import Iterator, Sequence

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from perimetro.core import manifest as m
from perimetro.core.crypto import MasterKey
from perimetro.core.queue import ACK_PREFIX, EGRESS_QUEUE, EgressMessage, StepMessage, decode
from perimetro.core.verification import VerificationChallenge
from perimetro.db.admin import create_organization
from perimetro.db.session import Database
from perimetro.orchestrator.resolution import Resolution
from perimetro.orchestrator.service import Config, run_once, serve

from .conftest import DbEnv

MASTER = MasterKey("kek-1", secrets.token_bytes(32))
_PRIV = Ed25519PrivateKey.generate()
KEY = m.SigningKey("orq-1", _PRIV)
KEYRING = {"orq-1": _PRIV.public_key()}
IP = "81.92.200.10"


class Resolver:
    def __init__(self, answers: dict[str, list[str]], ptrs: dict[str, list[str]]) -> None:
        self.answers, self.ptrs = answers, ptrs

    def resolve(self, hostname: str) -> Resolution:
        ips = tuple(ipaddress.ip_address(i) for i in self.answers.get(hostname, []))
        return Resolution(hostname, ips, ())

    def ptr(self, ip: object) -> Sequence[str]:
        return self.ptrs.get(str(ip), [])


class Broker:
    """Simula o broker e o controlador de egress (confirma ou não)."""

    def __init__(self, *, ack: bool = True, refused: Sequence[str] = ()) -> None:
        self.lists: dict[str, list[bytes]] = {}
        self.keys: dict[str, bytes] = {}
        self.ack, self.refused = ack, list(refused)

    def rpush(self, name: str, *values: bytes) -> int:
        self.lists.setdefault(name, []).extend(values)
        if name == EGRESS_QUEUE and self.ack:
            msg = decode(values[-1], EgressMessage)
            if msg.action == "grant":
                job = json.loads(m._b64d(msg.token.split(".")[1]))["job_id"]
                self.keys[f"{ACK_PREFIX}{job}"] = json.dumps(
                    {"refused_cooldown": self.refused}
                ).encode()
        return len(self.lists[name])

    def exists(self, *names: str) -> int:
        return sum(n in self.keys for n in names)

    def get(self, name: str) -> bytes | None:
        return self.keys.get(name)


@pytest.fixture(scope="module")
def db(db_env: DbEnv) -> Iterator[Database]:
    database = Database(db_env.app_dsn, max_size=4)
    database.open()
    yield database
    database.close()


def _cfg(txt_ok: bool = True, **kw: object) -> tuple[Config, dict[str, VerificationChallenge]]:
    challenges: dict[str, VerificationChallenge] = {}

    def txt(name: str) -> list[bytes]:
        for c in challenges.values():
            if c.record_name == name and txt_ok:
                return [c.record_value.encode()]
        return []

    resolver = Resolver({"www.empresa.pt": [IP]}, {IP: ["www.empresa.pt"]})
    cfg = Config(key=KEY, txt_lookup=txt, resolver=resolver, ack_timeout=0.2, **kw)  # type: ignore[arg-type]
    return cfg, challenges


def _queued_scan(
    db: Database,
    challenges: dict[str, VerificationChallenge],
    hostnames: list[str],
    verified: bool = True,
) -> tuple[uuid.UUID, uuid.UUID]:
    user = db.resolve_user("https://idp.test", secrets.token_hex(8), None)
    org = create_organization(db, MASTER, "Org", user)
    token = secrets.token_urlsafe(32)
    with db.tenant(org) as conn:
        dom = conn.execute(
            "INSERT INTO perimetro.domains (org_id, name, token, status) "
            "VALUES (%s, 'empresa.pt', %s, %s) RETURNING id",
            (org, token, "verified" if verified else "pending"),
        ).fetchone()
        assert dom is not None
        job = conn.execute(
            "INSERT INTO perimetro.scan_jobs (org_id, domain_id, requested_by, hostnames) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (org, dom["id"], user, hostnames),
        ).fetchone()
    assert job is not None
    challenges[str(org)] = VerificationChallenge(domain="empresa.pt", token=token)
    return org, uuid.UUID(str(job["id"]))


def _job(db: Database, org: uuid.UUID, job: uuid.UUID) -> dict[str, object]:
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT status, reason, manifest_token FROM perimetro.scan_jobs WHERE id = %s", (job,)
        ).fetchone()
    assert row is not None
    return row


def _drain(db: Database, broker: Broker, cfg: Config) -> None:
    while run_once(db, broker, cfg) is not None:
        pass


def test_happy_path_signs_stores_and_dispatches(db: Database) -> None:
    cfg, challenges = _cfg()
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"])
    broker = Broker()
    _drain(db, broker, cfg)
    row = _job(db, org, job)
    assert row["status"] == "running"
    manifest = m.verify(str(row["manifest_token"]), KEYRING, m.MemoryNonceStore(), consume=False)
    assert manifest.org_id == str(org) and manifest.job_id == str(job)
    assert [t.ip for t in manifest.targets] == [IP]
    steps = [
        decode(v, StepMessage).tool
        for q in ("perimetro:q:ports", "perimetro:q:web", "perimetro:q:vuln")
        for v in broker.lists.get(q, [])
    ]
    assert set(steps) == {m.Tool.NMAP, m.Tool.HTTPX, m.Tool.NUCLEI, m.Tool.JSSCAN}


def test_txt_removed_fails_without_dispatch(db: Database) -> None:
    cfg, challenges = _cfg(txt_ok=False)
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"])
    broker = Broker()
    _drain(db, broker, cfg)
    row = _job(db, org, job)
    assert row["status"] == "failed" and "TXT" in str(row["reason"])
    assert broker.lists == {}


def test_unverified_domain_and_out_of_scope_names_fail(db: Database) -> None:
    cfg, challenges = _cfg()
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"], verified=False)
    org2, job2 = _queued_scan(db, challenges, ["www.outra.pt", "sem-dns.empresa.pt"])
    broker = Broker()
    _drain(db, broker, cfg)
    assert _job(db, org, job)["reason"] == "o domínio deixou de estar verificado"
    assert _job(db, org2, job2)["status"] == "failed"
    assert broker.lists == {}


def test_no_egress_ack_fails_and_revokes(db: Database) -> None:
    cfg, challenges = _cfg()
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"])
    broker = Broker(ack=False)
    _drain(db, broker, cfg)
    assert _job(db, org, job)["status"] == "failed"
    actions = [decode(v, EgressMessage).action for v in broker.lists[EGRESS_QUEUE]]
    assert actions == ["grant", "revoke"]
    assert "perimetro:q:ports" not in broker.lists


def test_cooldown_refusal_is_audited(db: Database) -> None:
    cfg, challenges = _cfg()
    org, _job_id = _queued_scan(db, challenges, ["www.empresa.pt"])
    _drain(db, Broker(refused=[IP]), cfg)
    with db.tenant(org) as conn:
        row = conn.execute(
            "SELECT details FROM perimetro.audit_log WHERE action = 'scan.ips_em_pausa_24h'"
        ).fetchone()
    assert row is not None and row["details"] == {"ips": [IP]}


def test_private_ip_never_planned_outside_lab(db: Database) -> None:
    cfg, challenges = _cfg()
    cfg = Config(
        key=KEY,
        txt_lookup=cfg.txt_lookup,
        resolver=Resolver({"www.empresa.pt": ["10.0.0.5"]}, {}),
        ack_timeout=0.2,
    )
    org, job = _queued_scan(db, challenges, ["www.empresa.pt"])
    broker = Broker()
    _drain(db, broker, cfg)
    assert _job(db, org, job)["status"] == "failed"
    assert broker.lists == {}


def test_serve_loop_sweeps_and_idles(db: Database) -> None:
    cfg, _ = _cfg()
    sleeps: list[float] = []
    _drain(db, Broker(), cfg)
    serve(db, Broker(), cfg, sleep=sleeps.append, iterations=2)
    assert sleeps == [2, 2]
