"""Fase 1c: planeamento, worker comprometido, caos DNS e controlador de egress."""

from __future__ import annotations

import ipaddress
import itertools
import shutil
import subprocess
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from perimetro.core import manifest as m
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.core.netpolicy import IPAddress, ScopePolicy
from perimetro.core.nonces import RedisNonceStore
from perimetro.core.verification import VerificationChallenge
from perimetro.egress.controller import EgressError, grant_for, handle_plan, nft_batch
from perimetro.orchestrator.planner import PlanningError, plan_job
from perimetro.orchestrator.resolution import Resolution, confirmed_ptr_names
from perimetro.scanners.commands import Command
from perimetro.scanners.runner import RunResult
from perimetro.worker.execute import StepError, WorkerRole, execute_step

KEY = m.SigningKey("orq-1", Ed25519PrivateKey.generate())
KEYRING = {"orq-1": KEY.signer.public_key()}
NOW = datetime(2026, 12, 14, 20, 0, tzinfo=UTC)
OWNED = "81.92.200.10"  # dentro do bloco declarado 81.92.0.0/16
FOREIGN = "93.184.216.34"  # IP público sem prova de propriedade
CHALLENGE = VerificationChallenge(domain="exemplo.pt", token="t" * 43)


def TXT_OK(name: str) -> list[bytes]:  # noqa: N802 - constante de teste
    assert name == CHALLENGE.record_name
    return [CHALLENGE.record_value.encode()]


POLICY = ScopePolicy(
    verified_scope="exemplo.pt",
    declared_networks=(ipaddress.ip_network("81.92.0.0/16"),),
)


class FakeResolver:
    """Resolver programável. ``answers`` pode ser uma sequência que roda a cada pedido
    (simula TTL de 1 s com respostas a alternar)."""

    def __init__(
        self,
        answers: dict[str, Sequence[Sequence[str]]],
        cnames: dict[str, tuple[str, ...]] | None = None,
        ptrs: dict[str, list[str]] | None = None,
    ) -> None:
        self._cycles = {h: itertools.cycle(a) for h, a in answers.items()}
        self._cnames = cnames or {}
        self._ptrs = ptrs or {}
        self.queries: list[str] = []

    def resolve(self, hostname: str) -> Resolution:
        self.queries.append(hostname)
        cycle = self._cycles.get(hostname)
        ips = tuple(ipaddress.ip_address(i) for i in next(cycle)) if cycle else ()
        return Resolution(hostname, ips, self._cnames.get(hostname, ()))

    def ptr(self, ip: IPAddress) -> Sequence[str]:
        return self._ptrs.get(str(ip), [])


class RecordingRunner:
    def __init__(self) -> None:
        self.commands: list[Command] = []

    def __call__(self, command: Command) -> RunResult:
        self.commands.append(command)
        return RunResult(returncode=0, stdout=b"{}", duration_seconds=0.1)


def _plan(resolver: FakeResolver, hosts: Sequence[str]) -> str:
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=hosts,
        resolver=resolver,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        now=NOW,
    )
    assert planned is not None
    return planned.token


# --- Orquestrador -----------------------------------------------------------------


def test_planner_assigns_tools_by_authorization_state() -> None:
    resolver = FakeResolver(
        {
            "www.exemplo.pt": [[OWNED]],
            "loja.exemplo.pt": [[FOREIGN]],
            "intra.exemplo.pt": [["10.0.0.5"]],
            "cdn.exemplo.pt": [[OWNED]],
        },
        cnames={"cdn.exemplo.pt": ("exemplo.cloudfront.net",)},
    )
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=[
            "WWW.exemplo.pt",
            "loja.exemplo.pt",
            "intra.exemplo.pt",
            "cdn.exemplo.pt",
            "nada.exemplo.pt",
            "fora.org",
            "-x",
        ],
        resolver=resolver,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        now=NOW,
    )
    assert planned is not None
    by_host = {t.hostname: t for t in planned.targets}
    assert by_host["www.exemplo.pt"].state is S.ACTIVE
    assert m.Tool.NAABU in by_host["www.exemplo.pt"].tools
    # Sem prova de propriedade do IP e via CDN partilhada: só sonda HTTP passiva.
    assert by_host["loja.exemplo.pt"].tools == (m.Tool.HTTPX,)
    assert by_host["cdn.exemplo.pt"].tools == (m.Tool.HTTPX,)
    reasons = {s.hostname: s.reason for s in planned.skipped}
    assert reasons["intra.exemplo.pt"] == "IP não público ou reservado"
    assert reasons["nada.exemplo.pt"] == "sem registos A/AAAA"
    assert reasons["fora.org"] == "hostname fora do âmbito verificado"
    assert reasons["-x"] == "hostname inválido"


def test_planner_returns_none_without_authorized_targets() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [["127.0.0.1"]]})
    assert (
        plan_job(
            challenge=CHALLENGE,
            txt_lookup=TXT_OK,
            policy=POLICY,
            hostnames=["www.exemplo.pt"],
            resolver=resolver,
            key=KEY,
            job_id=uuid.uuid4(),
            org_id=uuid.uuid4(),
            now=NOW,
        )
        is None
    )


def test_ptr_counts_only_when_forward_confirmed() -> None:
    ip = ipaddress.ip_address(FOREIGN)
    # PTR mentiroso: aponta para um nome do âmbito que não resolve para este IP.
    liar = FakeResolver({"mail.exemplo.pt": [[OWNED]]}, ptrs={FOREIGN: ["mail.exemplo.pt"]})
    assert confirmed_ptr_names(liar, ip, "exemplo.pt") == ()
    honest = FakeResolver({"mail.exemplo.pt": [[FOREIGN]]}, ptrs={FOREIGN: ["mail.exemplo.pt"]})
    assert confirmed_ptr_names(honest, ip, "exemplo.pt") == ("mail.exemplo.pt",)


# --- Worker comprometido ou enganado ---------------------------------------------


def _run(
    token: str,
    tool: m.Tool,
    role: WorkerRole,
    resolver: FakeResolver,
    nonces: m.MemoryNonceStore | None = None,
) -> tuple[RecordingRunner, object]:
    runner = RecordingRunner()
    report = execute_step(
        token=token,
        tool=tool,
        role=role,
        keyring=KEYRING,
        nonces=nonces or m.MemoryNonceStore(),
        resolver=resolver,
        runner=runner,
        now=NOW + timedelta(minutes=1),
    )
    return runner, report


def test_worker_runs_only_plan_targets() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]], "loja.exemplo.pt": [[FOREIGN]]})
    token = _plan(resolver, ["www.exemplo.pt", "loja.exemplo.pt"])
    runner, _ = _run(token, m.Tool.NAABU, WorkerRole.PORTS, resolver)
    # O naabu só corre no alvo ACTIVE; o alvo PASSIVE nunca é varrido.
    assert [c.argv[2] for c in runner.commands] == [OWNED]


def test_worker_role_cannot_run_other_tools() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    with pytest.raises(StepError, match="papel"):
        _run(token, m.Tool.NUCLEI, WorkerRole.WEB, resolver)


def test_worker_rejects_forged_tampered_and_unknown_key_plans() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    key_id, payload, sig = token.split(".")
    # 1) o atacante troca o IP no payload e mantém a assinatura.
    tampered = m._b64d(payload).replace(OWNED.encode(), b"81.92.200.99")
    attempts = [
        f"{key_id}.{m._b64e(tampered)}.{sig}",
        # 2) assina com uma chave própria, reutilizando o key_id legítimo.
        m.sign(
            m.build_manifest(
                key_id="orq-1",
                job_id=str(uuid.uuid4()),
                org_id=str(uuid.uuid4()),
                scope="exemplo.pt",
                targets=[
                    m.Target(
                        hostname="www.exemplo.pt",
                        ip="81.92.200.99",
                        state=S.ACTIVE,
                        tools=(m.Tool.NAABU,),
                    )
                ],
                now=NOW,
            ),
            m.SigningKey("orq-1", Ed25519PrivateKey.generate()),
        ),
        # 3) key_id que não está no keyring (chave revogada).
        token.replace("orq-1.", "orq-0.", 1),
        "lixo",
    ]
    for bad in attempts:
        with pytest.raises(StepError, match="plano recusado"):
            _run(bad, m.Tool.NAABU, WorkerRole.PORTS, resolver)


def test_worker_rejects_expired_plan() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    with pytest.raises(StepError):
        execute_step(
            token=token,
            tool=m.Tool.NAABU,
            role=WorkerRole.PORTS,
            keyring=KEYRING,
            nonces=m.MemoryNonceStore(),
            resolver=resolver,
            runner=RecordingRunner(),
            now=NOW + timedelta(hours=2),
        )


def test_same_step_cannot_run_twice() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    nonces = m.MemoryNonceStore()
    _run(token, m.Tool.NAABU, WorkerRole.PORTS, resolver, nonces)
    with pytest.raises(StepError, match="replay"):
        _run(token, m.Tool.NAABU, WorkerRole.PORTS, resolver, nonces)
    # Outro passo do mesmo plano continua permitido.
    _run(token, m.Tool.NMAP, WorkerRole.PORTS, resolver, nonces)


# --- Caos DNS ----------------------------------------------------------------------


def test_dns_rebinding_between_plan_and_execution_is_skipped() -> None:
    plan_resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(plan_resolver, ["www.exemplo.pt"])
    for new_answer in (["169.254.169.254"], ["127.0.0.1"], [FOREIGN], []):
        hostile = FakeResolver({"www.exemplo.pt": [new_answer]})
        runner, report = _run(token, m.Tool.NAABU, WorkerRole.PORTS, hostile)
        assert runner.commands == []
        assert "DNS mudou" in report.outcomes[0].reason  # type: ignore[attr-defined]


def test_dns_chaos_ttl1_alternating_answers() -> None:
    # Resposta alterna a cada consulta entre o IP legítimo e o endpoint de metadados.
    chaos = FakeResolver({"www.exemplo.pt": [[OWNED], ["169.254.169.254"]]})
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=["www.exemplo.pt"],
        resolver=chaos,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        now=NOW,
    )
    assert planned is not None
    # Seja qual for a resposta, o plano só contém IP públicos e os comandos só usam IP do plano.
    assert {t.ip for t in planned.targets} == {OWNED}
    for _ in range(6):
        runner, _ = _run(planned.token, m.Tool.NAABU, WorkerRole.PORTS, chaos)
        for command in runner.commands:
            assert OWNED in command.argv
            assert "169.254.169.254" not in command.argv
    # Mesmo que o DNS devolva os metadados, a decisão de planeamento nunca os aceitaria.
    only_meta = FakeResolver({"www.exemplo.pt": [["169.254.169.254"]]})
    assert (
        plan_job(
            challenge=CHALLENGE,
            txt_lookup=TXT_OK,
            policy=POLICY,
            hostnames=["www.exemplo.pt"],
            resolver=only_meta,
            key=KEY,
            job_id=uuid.uuid4(),
            org_id=uuid.uuid4(),
            now=NOW,
        )
        is None
    )


# --- Controlador de egress --------------------------------------------------------


def test_egress_grant_and_batch() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, "2a01:4f8::10"]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    applied: list[str] = []
    grant = handle_plan(
        token, KEYRING, m.MemoryNonceStore(), apply=applied.append, now=NOW + timedelta(minutes=10)
    )
    assert grant.timeout_seconds == 50 * 60
    assert applied == [
        "add element inet perimetro_scan allowed_v4 { 81.92.200.10 timeout 3000s }\n"
        "add element inet perimetro_scan allowed_v6 { 2a01:4f8::10 timeout 3000s }\n"
    ]


def test_egress_rejects_bad_expired_and_replayed_plans() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    applied: list[str] = []
    nonces = m.MemoryNonceStore()
    with pytest.raises(EgressError):
        handle_plan(token[:-4] + "AAAA", KEYRING, nonces, apply=applied.append, now=NOW)
    with pytest.raises(EgressError):
        handle_plan(token, KEYRING, nonces, apply=applied.append, now=NOW + timedelta(hours=1))
    handle_plan(token, KEYRING, nonces, apply=applied.append, now=NOW)
    with pytest.raises(EgressError, match="já aplicado"):
        handle_plan(token, KEYRING, nonces, apply=applied.append, now=NOW)
    assert len(applied) == 1


def test_egress_refuses_forbidden_ip_even_if_signed() -> None:
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(uuid.uuid4()),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        lab_mode=True,
        now=NOW,
        targets=[
            m.Target(
                hostname="lab.exemplo.pt", ip="10.0.0.5", state=S.ACTIVE, tools=(m.Tool.NAABU,)
            )
        ],
    )
    assert grant_for(manifest, NOW).ips_v4 == ("10.0.0.5",)  # só no modo lab
    non_lab = manifest.model_copy(update={"lab_mode": False})
    with pytest.raises(EgressError, match="proibido"):
        grant_for(non_lab, NOW)


@pytest.mark.skipif(
    shutil.which("nft") is None or shutil.which("unshare") is None,
    reason="nft/unshare indisponíveis",
)
def test_egress_batch_loads_into_real_nftables(tmp_path: object) -> None:
    """Carrega a tabela base e o lote gerado num namespace de rede descartável."""
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, "2a01:4f8::10"]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    grant = handle_plan(
        token, KEYRING, m.MemoryNonceStore(), apply=lambda _: None, now=NOW + timedelta(minutes=1)
    )
    script = (
        "nft -f deploy/nftables/scan-egress.nft && nft -f - && "
        "nft list set inet perimetro_scan allowed_v4 && nft list set inet perimetro_scan allowed_v6"
    )
    proc = subprocess.run(  # noqa: S603
        ["unshare", "-rn", "sh", "-c", script],  # noqa: S607
        input=nft_batch(grant).encode(),
        capture_output=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0 and b"Operation not permitted" in proc.stderr:
        pytest.skip("namespaces de utilizador indisponíveis neste ambiente")
    assert proc.returncode == 0, proc.stderr.decode()
    out = proc.stdout.decode()
    assert "81.92.200.10 timeout" in out
    assert "2a01:4f8::10 timeout" in out


# --- Nonces no Redis ---------------------------------------------------------------


class FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, int] = {}

    def set(self, name: str, value: str, *, nx: bool, ex: int) -> bool | None:
        if nx and name in self.data:
            return None
        self.data[name] = ex
        return True


def test_redis_nonce_store() -> None:
    r = FakeRedis()
    store = RedisNonceStore(r)
    assert store.claim("abc:naabu", 100)
    assert not store.claim("abc:naabu", 100)
    assert not store.claim("bad key with spaces", 100)
    assert store.claim("long", 10**9)
    assert r.data["perimetro:nonce:long"] == 3 * 3600


def test_out_of_scope_names_are_never_resolved() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=["www.exemplo.pt", "vitima.org", "169.254.169.254"],
        resolver=resolver,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        now=NOW,
    )
    # Só nomes do âmbito: o alvo e as sondas de wildcard (nomes aleatórios do âmbito).
    assert {q for q in resolver.queries if not q.startswith("perimetro-wc-")} == {"www.exemplo.pt"}
    assert all(q.endswith(".exemplo.pt") for q in resolver.queries)


# --- Revisão de fecho da fase 1 ----------------------------------------------------


def _plan_kwargs(resolver: FakeResolver) -> dict[str, object]:
    return {
        "policy": POLICY,
        "hostnames": ["www.exemplo.pt"],
        "resolver": resolver,
        "key": KEY,
        "job_id": uuid.uuid4(),
        "org_id": uuid.uuid4(),
        "now": NOW,
    }


@pytest.mark.parametrize(
    "records",
    [[], [b"perimetro-verify=outro"], None],  # TXT retirado, TXT de outra pessoa, resolver em falha
)
def test_txt_is_revalidated_before_every_plan(records: list[bytes] | None) -> None:
    import dns.exception

    def lookup(_: str) -> list[bytes]:
        if records is None:
            raise dns.exception.Timeout
        return records

    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    with pytest.raises(PlanningError, match="TXT"):
        plan_job(challenge=CHALLENGE, txt_lookup=lookup, **_plan_kwargs(resolver))  # type: ignore[arg-type]
    assert resolver.queries == []  # nem chega a resolver alvos


def test_challenge_must_match_policy_scope() -> None:
    other = VerificationChallenge(domain="outro.pt", token="t" * 43)
    with pytest.raises(PlanningError, match="âmbito"):
        plan_job(
            challenge=other,
            txt_lookup=lambda _: [other.record_value.encode()],
            **_plan_kwargs(FakeResolver({})),
        )  # type: ignore[arg-type]


class WildcardResolver(FakeResolver):
    def resolve(self, hostname: str) -> Resolution:
        self.queries.append(hostname)
        if hostname.endswith(".exemplo.pt"):
            return Resolution(hostname, (ipaddress.ip_address(OWNED),), ())
        return Resolution(hostname, (), ())


def test_dns_wildcard_is_capped() -> None:
    resolver = WildcardResolver({})
    hosts = [f"h{i}.exemplo.pt" for i in range(100)]
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=hosts,
        resolver=resolver,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        now=NOW,
    )
    assert planned is not None
    assert len(planned.targets) == 8
    assert sum(s.reason.startswith("DNS wildcard") for s in planned.skipped) == 92


def test_out_of_scope_ptr_names_are_not_resolved() -> None:
    resolver = FakeResolver({"vitima.org": [[FOREIGN]]}, ptrs={FOREIGN: ["vitima.org"]})
    assert confirmed_ptr_names(resolver, ipaddress.ip_address(FOREIGN), "exemplo.pt") == ()
    assert resolver.queries == []
