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
from perimetro.egress.controller import (
    EgressError,
    WorkerAddresses,
    grant_for,
    handle_plan,
    nft_batch,
    revoke_plan,
)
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
W_NMAP, W_HTTPX, W_NUCLEI = "172.31.250.11", "172.31.250.12", "172.31.250.13"
WORKERS = WorkerAddresses.parse(
    f"nmap={W_NMAP}, httpx={W_HTTPX},nuclei={W_NUCLEI},jsscan={W_NUCLEI}"
)
V6_TARGET = "2a01:4f8::10"
W6_NMAP, W6_HTTPX, W6_NUCLEI = (f"fd7a:5c2e:91b4:250::{n}" for n in (11, 12, 13))
WORKERS_DUAL = WorkerAddresses.parse(
    f"nmap={W_NMAP},httpx={W_HTTPX},nuclei={W_NUCLEI},jsscan={W_NUCLEI}",
    f"nmap={W6_NMAP},httpx={W6_HTTPX},nuclei={W6_NUCLEI},jsscan={W6_NUCLEI}",
)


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
    assert m.Tool.NMAP in by_host["www.exemplo.pt"].tools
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
    runner, _ = _run(token, m.Tool.NMAP, WorkerRole.PORTS, resolver)
    # O nmap só corre no alvo ACTIVE; o alvo PASSIVE nunca é varrido.
    assert [c.argv[-1] for c in runner.commands] == [OWNED]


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
                        tools=(m.Tool.NMAP,),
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
            _run(bad, m.Tool.NMAP, WorkerRole.PORTS, resolver)


def test_worker_rejects_expired_plan() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    with pytest.raises(StepError):
        execute_step(
            token=token,
            tool=m.Tool.NMAP,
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
    _run(token, m.Tool.NMAP, WorkerRole.PORTS, resolver, nonces)
    with pytest.raises(StepError, match="replay"):
        _run(token, m.Tool.NMAP, WorkerRole.PORTS, resolver, nonces)
    # Outro passo do mesmo plano continua permitido.
    _run(token, m.Tool.HTTPX, WorkerRole.WEB, resolver, nonces)


# --- Caos DNS ----------------------------------------------------------------------


def test_dns_rebinding_between_plan_and_execution_is_skipped() -> None:
    plan_resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(plan_resolver, ["www.exemplo.pt"])
    for new_answer in (["169.254.169.254"], ["127.0.0.1"], [FOREIGN], []):
        hostile = FakeResolver({"www.exemplo.pt": [new_answer]})
        runner, report = _run(token, m.Tool.NMAP, WorkerRole.PORTS, hostile)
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
        runner, _ = _run(planned.token, m.Tool.NMAP, WorkerRole.PORTS, chaos)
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
        token,
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=applied.append,
        now=NOW + timedelta(minutes=10),
    )
    assert grant.timeout_seconds == 50 * 60
    # Um par por ferramenta do alvo; sem IPv6 nos workers, o alvo IPv6 fica de fora.
    assert applied == [
        "add element inet perimetro_scan allowed_v4 { "
        f"{W_NMAP} . {OWNED} timeout 3000s, "
        f"{W_HTTPX} . {OWNED} timeout 3000s, "
        f"{W_NUCLEI} . {OWNED} timeout 3000s }}\n"
    ]
    assert grant.targets == (OWNED,)
    assert grant.skipped_v6 == ("2a01:4f8::10",)


def test_egress_ipv6_uses_the_worker_ipv6_address() -> None:
    """ADR 0042: com IPv6 configurado, o alvo IPv6 abre pares com o IP IPv6 fixo do mesmo
    worker, em @allowed_v6, na mesma transação que o IPv4."""
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, V6_TARGET]]})
    applied: list[str] = []
    grant = handle_plan(
        _plan(resolver, ["www.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS_DUAL,
        apply=applied.append,
        now=NOW + timedelta(minutes=10),
    )
    assert grant.skipped_v6 == ()
    assert grant.targets == tuple(sorted((OWNED, V6_TARGET)))
    # O alvo IPv6 não tem prova de propriedade (só o bloco IPv4 foi declarado): só httpx.
    assert applied == [
        "add element inet perimetro_scan allowed_v4 { "
        f"{W_NMAP} . {OWNED} timeout 3000s, "
        f"{W_HTTPX} . {OWNED} timeout 3000s, "
        f"{W_NUCLEI} . {OWNED} timeout 3000s }}\n"
        "add element inet perimetro_scan allowed_v6 { "
        f"{W6_HTTPX} . {V6_TARGET} timeout 3000s }}\n"
    ]
    # Nunca um IP de origem de uma família com destino da outra.
    for src, dst in grant.pairs:
        assert (":" in src) == (":" in dst)


def test_egress_ipv6_target_without_v4_still_opens_v6() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[V6_TARGET]]})
    grant = handle_plan(
        _plan(resolver, ["www.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS_DUAL,
        apply=lambda _: None,
        now=NOW,
    )
    assert grant.pairs == ((W6_HTTPX, V6_TARGET),)
    assert "allowed_v4" not in nft_batch(grant)


def test_revoke_cuts_both_families() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, V6_TARGET]]})
    applied: list[str] = []
    revoke_plan(
        _plan(resolver, ["www.exemplo.pt"]),
        KEYRING,
        workers=WORKERS_DUAL,
        apply=applied.append,
        mark_revoked=lambda n, t: None,
        now=NOW,
    )
    assert applied == [
        f"delete element inet perimetro_scan allowed_v4 {{ {w} . {OWNED} }}\n"
        for w in (W_NMAP, W_HTTPX, W_NUCLEI)
    ] + [
        f"delete element inet perimetro_scan allowed_v6 {{ {w} . {V6_TARGET} }}\n"
        for w in (W6_NMAP, W6_HTTPX, W6_NUCLEI)
    ]


@pytest.mark.parametrize(
    "raw6",
    [
        "nmap",
        "nmap=172.31.250.11,httpx=::2,nuclei=::3,jsscan=::3",  # IPv4 no lugar do IPv6
        "nmap=fd00::11",  # não cobre as mesmas ferramentas que o IPv4
        "nmap=fd00::11,httpx=fd00::12,nuclei=fd00::13,jsscan=fd00::13,subfinder=fd00::14",
        "nmap=fd00::11,nmap=fd00::12,httpx=fd00::12,nuclei=fd00::13,jsscan=fd00::13",
        "nmap=fd00::zz,httpx=fd00::12,nuclei=fd00::13,jsscan=fd00::13",
    ],
)
def test_worker_ipv6_addresses_are_validated(raw6: str) -> None:
    with pytest.raises(EgressError):
        WorkerAddresses.parse(
            f"nmap={W_NMAP},httpx={W_HTTPX},nuclei={W_NUCLEI},jsscan={W_NUCLEI}", raw6
        )


def test_worker_ipv6_is_optional() -> None:
    assert not WORKERS.ipv6
    assert WorkerAddresses.parse(f"nmap={W_NMAP}", "  ").by_tool_v6 == {}
    assert WORKERS_DUAL.ipv6


def test_egress_pairs_follow_the_tools_of_each_target() -> None:
    # Alvo sem prova de propriedade do IP: só httpx. Os workers de portas e de
    # vulnerabilidades não podem chegar a ele, mesmo estando no mesmo plano.
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]], "loja.exemplo.pt": [[FOREIGN]]})
    token = _plan(resolver, ["www.exemplo.pt", "loja.exemplo.pt"])
    grant = handle_plan(
        token, KEYRING, m.MemoryNonceStore(), workers=WORKERS, apply=lambda _: None, now=NOW
    )
    assert set(grant.pairs) == {
        (W_NMAP, OWNED),
        (W_HTTPX, OWNED),
        (W_NUCLEI, OWNED),
        (W_HTTPX, FOREIGN),
    }


def test_egress_plan_without_ipv4_applies_nothing() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [["2a01:4f8::10"]]})
    applied: list[str] = []
    grant = handle_plan(
        _plan(resolver, ["www.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=applied.append,
        now=NOW,
    )
    assert grant.pairs == ()
    assert applied == []
    assert nft_batch(grant) == ""


def test_egress_refuses_tool_without_worker_before_cooldown() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    only_nmap = WorkerAddresses.parse(f"nmap={W_NMAP}")
    cooldown = m.MemoryNonceStore()
    with pytest.raises(EgressError, match="sem worker"):
        handle_plan(
            _plan(resolver, ["www.exemplo.pt"]),
            KEYRING,
            m.MemoryNonceStore(),
            workers=only_nmap,
            apply=lambda _: None,
            cooldown=cooldown,
            now=NOW,
        )
    # A recusa não gastou a janela de 24 h do IP.
    grant = handle_plan(
        _plan(resolver, ["www.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=lambda _: None,
        cooldown=cooldown,
        now=NOW,
    )
    assert grant.cooldown_refused == ()


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "nmap",
        "nmap=",
        "nmap=2a01:4f8::1",
        "nmap=172.31.250.11,nmap=172.31.250.12",
        "zmap=172.31.250.11",
        "nmap=172.31.250.256",
        "nmap=172.31.250.11 . 1.1.1.1",
    ],
)
def test_worker_addresses_are_validated(raw: str) -> None:
    with pytest.raises(EgressError):
        WorkerAddresses.parse(raw)


def test_egress_rejects_bad_expired_and_replayed_plans() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    applied: list[str] = []
    nonces = m.MemoryNonceStore()
    kw = {"workers": WORKERS, "apply": applied.append}
    with pytest.raises(EgressError):
        handle_plan(token[:-4] + "AAAA", KEYRING, nonces, now=NOW, **kw)  # type: ignore[arg-type]
    with pytest.raises(EgressError):
        handle_plan(token, KEYRING, nonces, now=NOW + timedelta(hours=1), **kw)  # type: ignore[arg-type]
    handle_plan(token, KEYRING, nonces, now=NOW, **kw)  # type: ignore[arg-type]
    with pytest.raises(EgressError, match="já aplicado"):
        handle_plan(token, KEYRING, nonces, now=NOW, **kw)  # type: ignore[arg-type]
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
            m.Target(hostname="lab.exemplo.pt", ip="10.0.0.5", state=S.ACTIVE, tools=(m.Tool.NMAP,))
        ],
    )
    with pytest.raises(EgressError, match="lab"):
        grant_for(manifest, NOW, workers=WORKERS)  # produção recusa planos de laboratório
    assert grant_for(manifest, NOW, workers=WORKERS, allow_lab=True).pairs == (
        (W_NMAP, "10.0.0.5"),
    )
    non_lab = manifest.model_copy(update={"lab_mode": False})
    with pytest.raises(EgressError, match="proibido"):
        grant_for(non_lab, NOW, workers=WORKERS)


@pytest.mark.skipif(
    shutil.which("nft") is None or shutil.which("unshare") is None,
    reason="nft/unshare indisponíveis",
)
@pytest.mark.parametrize("dual", [False, True], ids=["so-ipv4", "ipv4-e-ipv6"])
def test_egress_batch_loads_into_real_nftables(dual: bool) -> None:
    """Carrega a tabela base e o lote gerado num namespace de rede descartável."""
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, "2a01:4f8::10"]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    grant = handle_plan(
        token,
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS_DUAL if dual else WORKERS,
        apply=lambda _: None,
        now=NOW + timedelta(minutes=1),
    )
    script = (
        "nft -f deploy/nftables/scan-egress.nft && nft -f - && "
        "nft list set inet perimetro_scan allowed_v4 && "
        "nft list set inet perimetro_scan allowed_v6 && "
        "nft list set inet perimetro_scan workers_v4"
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
    for worker in (W_NMAP, W_HTTPX, W_NUCLEI):
        assert f"{worker} . 81.92.200.10 timeout" in out
    assert (f"{W6_HTTPX} . 2a01:4f8::10 timeout" in out) is dual
    if not dual:
        assert "2a01:4f8::10" not in out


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


class SetRevocations:
    def __init__(self, revoked: set[str] | None = None, after: int | None = None) -> None:
        self.revoked = revoked or set()
        self.calls = 0
        self.after = after

    def is_revoked(self, nonce: str) -> bool:
        self.calls += 1
        if self.after is not None and self.calls > self.after:
            return True
        return nonce in self.revoked


def _lab_token() -> str:
    manifest = m.build_manifest(
        key_id="orq-1",
        job_id=str(uuid.uuid4()),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        lab_mode=True,
        now=NOW,
        targets=[
            m.Target(hostname="lab.exemplo.pt", ip="10.0.0.5", state=S.ACTIVE, tools=(m.Tool.NMAP,))
        ],
    )
    return m.sign(manifest, KEY)


def test_lab_plans_need_local_authorization() -> None:
    token = _lab_token()
    resolver = FakeResolver({"lab.exemplo.pt": [["10.0.0.5"]]})
    with pytest.raises(StepError, match="lab"):
        _run(token, m.Tool.NMAP, WorkerRole.PORTS, resolver)
    with pytest.raises(EgressError, match="lab"):
        handle_plan(
            token, KEYRING, m.MemoryNonceStore(), workers=WORKERS, apply=lambda _: None, now=NOW
        )
    runner = RecordingRunner()
    execute_step(
        token=token,
        tool=m.Tool.NMAP,
        role=WorkerRole.PORTS,
        keyring=KEYRING,
        nonces=m.MemoryNonceStore(),
        resolver=resolver,
        runner=runner,
        allow_lab=True,
        now=NOW + timedelta(minutes=1),
    )
    assert len(runner.commands) == 1


def test_revoked_plan_is_refused_and_stops_midway() -> None:
    resolver = FakeResolver({"a.exemplo.pt": [[OWNED]], "b.exemplo.pt": [["81.92.200.11"]]})
    token = _plan(resolver, ["a.exemplo.pt", "b.exemplo.pt"])
    nonce = m.verify(token, KEYRING, m.MemoryNonceStore(), now=NOW, consume=False).nonce
    with pytest.raises(StepError, match="revogado"):
        execute_step(
            token=token,
            tool=m.Tool.NMAP,
            role=WorkerRole.PORTS,
            keyring=KEYRING,
            nonces=m.MemoryNonceStore(),
            resolver=resolver,
            runner=RecordingRunner(),
            revocations=SetRevocations({nonce}),
            now=NOW,
        )
    runner = RecordingRunner()
    # Revogado depois do primeiro alvo: o segundo já não corre.
    report = execute_step(
        token=token,
        tool=m.Tool.NMAP,
        role=WorkerRole.PORTS,
        keyring=KEYRING,
        nonces=m.MemoryNonceStore(),
        resolver=resolver,
        runner=runner,
        revocations=SetRevocations(after=2),
        now=NOW,
    )
    assert len(runner.commands) == 1
    assert report.outcomes[-1].reason == "plano revogado"


def test_revoke_removes_ips_even_for_expired_plans() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED, "2a01:4f8::10"]]})
    token = _plan(resolver, ["www.exemplo.pt"])
    applied: list[str] = []
    marked: list[tuple[str, int]] = []

    def apply(batch: str) -> None:
        applied.append(batch)
        if W_HTTPX in batch:
            raise EgressError("par já expirado")  # não pode travar a remoção dos outros

    revoke_plan(
        token,
        KEYRING,
        workers=WORKERS,
        apply=apply,
        mark_revoked=lambda n, t: marked.append((n, t)),
        now=NOW + timedelta(hours=5),
    )
    # Corta o IP para todos os workers, um par por lote.
    assert applied == [
        f"delete element inet perimetro_scan allowed_v4 {{ {w} . 81.92.200.10 }}\n"
        for w in (W_NMAP, W_HTTPX, W_NUCLEI)
    ]
    assert len(marked) == 1
    with pytest.raises(EgressError):
        revoke_plan(
            token[:-4] + "AAAA",
            KEYRING,
            workers=WORKERS,
            apply=applied.append,
            mark_revoked=lambda n, t: None,
            now=NOW,
        )


def test_global_cooldown_per_ip_across_tenants() -> None:
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]], "loja.exemplo.pt": [[FOREIGN]]})
    cooldown = m.MemoryNonceStore()
    first = handle_plan(
        _plan(resolver, ["www.exemplo.pt", "loja.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=lambda _: None,
        cooldown=cooldown,
        now=NOW,
    )
    assert set(first.targets) == {OWNED, FOREIGN}
    # Outro plano (outra organização) para os mesmos IP nas 24 h seguintes.
    second = handle_plan(
        _plan(resolver, ["www.exemplo.pt", "loja.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=lambda _: None,
        cooldown=cooldown,
        now=NOW,
    )
    assert second.cooldown_refused == (OWNED,)  # ativo: bloqueado
    # Só sonda passiva: não conta para o limite.
    assert second.pairs == ((W_HTTPX, FOREIGN),)


def test_cooldown_is_claimed_once_per_ip_within_a_plan() -> None:
    # Dois nomes com o mesmo IP no mesmo plano contam como um só scan ativo.
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]], "api.exemplo.pt": [[OWNED]]})
    grant = handle_plan(
        _plan(resolver, ["www.exemplo.pt", "api.exemplo.pt"]),
        KEYRING,
        m.MemoryNonceStore(),
        workers=WORKERS,
        apply=lambda _: None,
        cooldown=m.MemoryNonceStore(),
        now=NOW,
    )
    assert grant.cooldown_refused == ()
    assert grant.targets == (OWNED,)


class FakeQueueClient:
    def __init__(self, items: list[bytes]) -> None:
        self.items = items
        self.pushed: list[bytes] = []
        self.keys: set[str] = set()

    def blpop(self, keys: list[str], timeout: int) -> tuple[bytes, bytes] | None:
        return (b"q", self.items.pop(0)) if self.items else None

    # Fila durável (ADR 0050): a lista em curso é só registada.
    def blmove(self, src: str, dst: str, timeout: float, a: str, b: str) -> bytes | None:
        return self.items.pop(0) if self.items else None

    def lrange(self, name: str, start: int, end: int) -> list[bytes]:
        return []

    def lrem(self, name: str, count: int, value: bytes) -> int:
        return 1

    def get(self, name: str) -> None:
        return None

    def rpush(self, name: str, value: bytes) -> int:
        self.pushed.append(value)
        return len(self.pushed)

    def set(self, name: str, value: str, *, nx: bool, ex: int) -> bool | None:
        if name in self.keys:
            return None
        self.keys.add(name)
        return True

    def exists(self, *names: str) -> int:
        return 0


def test_worker_exits_after_max_tasks() -> None:
    from perimetro.core.queue import StepMessage, encode
    from perimetro.worker.service import serve

    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    msgs = [
        encode(StepMessage(token=_plan(resolver, ["www.exemplo.pt"]), tool=m.Tool.NMAP))
        for _ in range(5)
    ] + [b"lixo"]
    client = FakeQueueClient(msgs)
    # Os planos foram emitidos em NOW (fixo); usar o relógio real tornaria-os expirados,
    # por isso o worker recusa-os: o que se testa aqui é o limite de tarefas.
    assert (
        serve(
            client,
            role=WorkerRole.PORTS,
            keyring=KEYRING,
            resolver=resolver,
            runner=RecordingRunner(),
            max_tasks=3,
        )
        == 3
    )
    assert len(client.items) == 3
    with pytest.raises(ValueError, match="max_tasks"):
        serve(
            client,
            role=WorkerRole.PORTS,
            keyring=KEYRING,
            resolver=resolver,
            runner=RecordingRunner(),
            max_tasks=0,
        )


def test_egress_service_grant_ack_and_revoke() -> None:
    import json as _json

    from perimetro.core.queue import EgressMessage, encode
    from perimetro.egress.service import process_message

    class Client(FakeQueueClient):
        def __init__(self) -> None:
            super().__init__([])
            self.values: dict[str, str] = {}

        def set(self, name: str, value: str, *, nx: bool = False, ex: int) -> bool | None:  # type: ignore[override]
            if nx and name in self.values:
                return None
            self.values[name] = value
            return True

    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    planned = plan_job(
        challenge=CHALLENGE,
        txt_lookup=TXT_OK,
        policy=POLICY,
        hostnames=["www.exemplo.pt"],
        resolver=resolver,
        key=KEY,
        job_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
    )
    assert planned is not None
    client = Client()
    applied: list[str] = []
    kwargs = {
        "nonces": m.MemoryNonceStore(),
        "cooldown": m.MemoryNonceStore(),
        "allow_lab": False,
        "apply": applied.append,
        "workers": WORKERS,
    }
    grant = encode(EgressMessage(token=planned.token))
    assert process_message(client, grant, KEYRING, **kwargs) == "granted"  # type: ignore[arg-type]
    ack = next(v for k, v in client.values.items() if k.startswith("perimetro:egress:ack:"))
    assert _json.loads(ack) == {"refused_cooldown": []}
    assert process_message(client, grant, KEYRING, **kwargs) == "refused"  # type: ignore[arg-type]
    revoke_msg = encode(EgressMessage(token=planned.token, action="revoke"))
    assert process_message(client, revoke_msg, KEYRING, **kwargs) == "revoked"  # type: ignore[arg-type]
    assert any(k.startswith("perimetro:revoked:") for k in client.values)
    assert applied[-1].startswith("delete element")
    assert process_message(client, b"{}", KEYRING, **kwargs) == "refused"  # type: ignore[arg-type]


def test_naabu_is_not_planned_nor_executable_in_mvp() -> None:
    # ADR 0010: o naabu saiu do MVP; nenhum papel o executa e o planeador não o emite.
    from perimetro.worker.execute import ROLE_TOOLS

    assert all(m.Tool.NAABU not in tools for tools in ROLE_TOOLS.values())
    resolver = FakeResolver({"www.exemplo.pt": [[OWNED]]})
    planned = plan_job(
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
    assert planned is not None
    assert planned.targets
    assert all(m.Tool.NAABU not in t.tools for t in planned.targets)
