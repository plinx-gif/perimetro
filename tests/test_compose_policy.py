"""Política de implantação como código: invariantes de endurecimento do Compose.

Corre em todos os commits (sem Docker). Uma alteração que, por exemplo, monte o socket
Docker num worker ou lhe dê acesso a outra rede falha aqui antes de chegar a produção.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

COMPOSE = Path(__file__).resolve().parents[1] / "deploy" / "compose.yaml"
SPEC: dict[str, Any] = yaml.safe_load(COMPOSE.read_text())
SERVICES: dict[str, dict[str, Any]] = SPEC["services"]
WORKERS = [name for name in SERVICES if name.startswith("worker-")]


WRITABLE_VOLUMES = {
    ("broker-scan", "broker-scan-data:/data"),
    ("postgres", "postgres-data:/var/lib/postgresql/data"),
    ("caddy", "caddy-data:/data"),  # certificados ACME
}


class _ComposeLoader(yaml.SafeLoader):
    """Aceita as etiquetas do Compose (!override, !reset) nas sobreposições."""


_ComposeLoader.add_constructor("!override", lambda loader, node: loader.construct_sequence(node))  # type: ignore[arg-type]
_ComposeLoader.add_constructor("!reset", lambda loader, node: None)  # type: ignore[arg-type]


def _lab() -> dict[str, Any]:
    text = (COMPOSE.parent / "lab" / "compose.lab.yaml").read_text()
    return yaml.load(text, Loader=_ComposeLoader)  # noqa: S506 - SafeLoader + 2 etiquetas


CORE = ("postgres", "db-init", "api", "orchestrator", "processor", "notifier", "intel")


def _networks(svc: dict[str, Any]) -> set[str]:
    nets = svc.get("networks", [])
    return set(nets)  # lista ou dicionário: em ambos os casos, os nomes


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_every_service_is_hardened(name: str) -> None:
    svc = SERVICES[name]
    assert svc.get("read_only") is True
    assert svc.get("cap_drop") == ["ALL"]
    if name != "egress-controller":
        assert "no-new-privileges:true" in svc.get("security_opt", [])
    assert svc.get("user") not in (None, "0", "0:0", "root"), "nenhum serviço como root"
    assert not svc.get("privileged", False)
    assert svc.get("pids_limit")
    assert svc.get("mem_limit")
    if name == "caddy":
        assert svc["ports"] == ["80:80", "443:443"], "só o Caddy publica portas"
    else:
        assert "ports" not in svc, "só o Caddy publica portas no Compose de produção"
    for volume in svc.get("volumes", []):
        assert "docker.sock" not in volume
        writable_ok = (name, volume) in WRITABLE_VOLUMES
        assert volume.endswith(":ro") or writable_ok, f"volume com escrita: {volume}"
    assert svc.get("pid") != "host" and svc.get("ipc") != "host"
    env = svc.get("environment", {})
    assert env.get("PERIMETRO_ALLOW_LAB") in (None, "0"), "modo lab nunca no Compose de produção"
    image = svc.get("image", "")
    assert ":dev" in image or "@sha256:" in image, "imagens externas fixadas por digest"


def test_only_egress_controller_has_capabilities_or_host_network() -> None:
    for name, svc in SERVICES.items():
        if name == "egress-controller":
            assert svc["cap_add"] == ["NET_ADMIN"]
            assert svc["network_mode"] == "host"
            assert svc["security_opt"] == []  # ver comentário no Compose e ADR 0009
        else:
            assert "cap_add" not in svc, name
            assert svc.get("network_mode") is None, name


@pytest.mark.parametrize("name", WORKERS)
def test_workers_are_confined(name: str) -> None:
    svc = SERVICES[name]
    assert _networks(svc) == {"scan", "scan-broker"}
    assert svc["user"] == "10001:10001"
    assert svc["dns"] == ["172.31.250.53"]
    assert svc["environment"]["PERIMETRO_RESOLVER"] == "172.31.250.53"
    assert 1 <= int(svc["environment"]["PERIMETRO_MAX_TASKS"]) <= 100
    role = svc["environment"]["PERIMETRO_ROLE"]
    assert name == f"worker-{role}"
    # Cada worker só recebe o segredo do seu papel.
    assert svc["secrets"] == [f"broker_worker-{role}"]
    assert f"worker-{role}@" in svc["environment"]["PERIMETRO_BROKER_URL"]
    assert "SIGNING" not in " ".join(svc["environment"])  # nunca a chave privada


def test_networks() -> None:
    nets = SPEC["networks"]
    assert nets["scan-broker"]["internal"] is True
    assert nets["scan"]["driver_opts"]["com.docker.network.bridge.name"] == "br-perim-scan"
    assert nets["scan"]["ipam"]["config"][0]["subnet"] == "172.31.250.0/24"
    assert nets["scan"]["enable_ipv6"] is True
    assert nets["scan"]["ipam"]["config"][1]["subnet"] == "fd7a:5c2e:91b4:250::/64"


@pytest.mark.parametrize("version", [4, 6])
def test_worker_ips_match_nftables_and_egress(version: int) -> None:
    """IP fixo por worker e por família, igual no Compose, no conjunto workers_v4/v6 e no
    mapa do egress (ADR 0021, ADR 0042)."""
    import ipaddress
    import re

    from perimetro.egress.controller import WorkerAddresses
    from perimetro.worker.execute import ROLE_TOOLS, WorkerRole

    scan = SPEC["networks"]["scan"]["ipam"]["config"][0 if version == 4 else 1]
    subnet = ipaddress.ip_network(scan["subnet"])
    assert subnet.version == version
    dynamic = ipaddress.ip_network(scan["ip_range"])
    # A sonda e a regra "to-host" contam com o anfitrião no 1.º endereço.
    assert ipaddress.ip_address(scan["gateway"]) == subnet.network_address + 1
    key = "ipv4_address" if version == 4 else "ipv6_address"
    fixed: dict[str, str] = {}
    for name in WORKERS:
        ip = SERVICES[name]["networks"]["scan"][key]
        assert ipaddress.ip_address(ip) in subnet
        # Fora do intervalo dinâmico: nenhum outro contentor pode receber este IP.
        assert ipaddress.ip_address(ip) not in dynamic
        fixed[name] = str(ipaddress.ip_address(ip))
    assert len(set(fixed.values())) == len(WORKERS)

    env = SERVICES["egress-controller"]["environment"]
    workers = WorkerAddresses.parse(env["PERIMETRO_WORKER_IPS"], env["PERIMETRO_WORKER_IPS6"])
    expected = {
        tool: fixed[name]
        for name in WORKERS
        for tool in ROLE_TOOLS[WorkerRole(SERVICES[name]["environment"]["PERIMETRO_ROLE"])]
    }
    assert dict(workers.by_tool if version == 4 else workers.by_tool_v6) == expected

    nft = (COMPOSE.parent / "nftables" / "scan-egress.nft").read_text()
    found = re.search(rf"set workers_v{version} \{{[^}}]*elements = \{{([^}}]*)\}}", nft)
    assert found is not None
    assert {e.strip() for e in found.group(1).split(",")} == set(fixed.values())
    # Origem fora dos workers é descartada antes de qualquer accept para fora.
    ip = "ip" if version == 4 else "ip6"
    spoof = nft.index(f"{ip} saddr != @workers_v{version}")
    assert spoof < nft.index(f"{ip} saddr . {ip} daddr @allowed_v{version} accept")
    assert spoof < nft.index("ip daddr 172.31.250.53 udp dport 53 accept")
    assert nft.index(f"{ip} daddr @blocked_v{version}") < nft.index(
        f"{ip} saddr . {ip} daddr @allowed_v{version} accept"
    )


def test_ipv6_exceptions_are_only_link_local_ndp() -> None:
    """Sem plano, o IPv6 só deixa passar descoberta de vizinhos com hop limit 255 (nunca
    encaminhada por um router): nada de ICMPv6 genérico nem RA."""
    nft = (COMPOSE.parent / "nftables" / "scan-egress.nft").read_text()
    rules = [
        ln.strip() for ln in nft.splitlines() if "icmpv6" in ln and not ln.strip().startswith("#")
    ]
    assert len(rules) == 2
    for rule in rules:
        assert (
            "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept"
            in rule
        )
    assert nft.index(rules[1]) < nft.index("ip6 saddr != @workers_v6")


def test_nftables_matches_compose() -> None:
    nft = (COMPOSE.parent / "nftables" / "scan-egress.nft").read_text()
    assert 'iifname != "br-perim-scan" accept' in nft
    assert "ip daddr 172.31.250.53 udp dport 53 accept" in nft
    assert 'iifname "br-perim-scan" counter log prefix "perimetro-scan-to-host " drop' in nft


def test_broker_state_survives_restart() -> None:
    cmd = SERVICES["broker-scan"]["command"]
    assert cmd[cmd.index("--appendonly") + 1] == "yes"


def test_build_sections_only_have_build_keys() -> None:
    # Regressão: um erro de indentação moveu "user" e "command" para dentro de "build",
    # o que deixava o serviço sem utilizador definido.
    for name, svc in SERVICES.items():
        build = svc.get("build")
        if build is not None:
            assert set(build) <= {"context", "dockerfile", "args"}, name


def test_production_compose_has_no_lab() -> None:
    # O modo lab só existe na sobreposição deploy/lab/compose.lab.yaml.
    assert "lab-target" not in SPEC["services"]
    for name, svc in SPEC["services"].items():
        env = svc.get("environment") or {}
        assert "PERIMETRO_ALLOW_LAB" not in env, name


def test_lab_overlay_only_adds_lab_switches() -> None:
    lab = _lab()
    for name, svc in lab["services"].items():
        if name in (
            "lab-target",
            "resolver",
            "api",
            "bff",
            "caddy",
            "lab-idp",
            "lab-client",
            "lab-zap",
            "lab-browser",
            "lab-rebind",
            "lab-hibp",
            "lab-webhook",
        ):
            continue
        if name == "notifier":
            assert svc["environment"] == {
                "PERIMETRO_ALLOW_LAB": "1",
                "PERIMETRO_LAB_ALERT_NETWORKS": "172.31.249.50/32",
                "PERIMETRO_LAB_CA_FILE": "/etc/perimetro/lab-ca.crt",
                "PERIMETRO_PUBLIC_ORIGIN": "https://perimetro.lab.invalid",
            }
            assert svc["volumes"] == ["../secrets/lab/tls/ca.crt:/etc/perimetro/lab-ca.crt:ro"]
            continue
        if name == "intel":
            assert svc == {
                "environment": {
                    "PERIMETRO_ALLOW_LAB": "1",
                    "PERIMETRO_INTEL_OFFLINE": "1",
                    "PERIMETRO_LAB_HIBP_API": "https://hibp.lab.invalid/api/v3",
                    "PERIMETRO_LAB_HIBP_NETWORKS": "172.31.248.60/32",
                    "PERIMETRO_LAB_CA_FILE": "/etc/perimetro/lab-ca.crt",
                },
                "volumes": ["../secrets/lab/tls/ca.crt:/etc/perimetro/lab-ca.crt:ro"],
            }
            continue
        if name == "orchestrator":
            assert svc["environment"] == {
                "PERIMETRO_ALLOW_LAB": "1",
                "PERIMETRO_LAB_NETWORKS": "172.31.250.100/32,fd7a:5c2e:91b4:250::100/128",
            }
            continue
        assert set(svc) == {"environment"}, name
        assert svc["environment"] == {"PERIMETRO_ALLOW_LAB": "1"}, name
    api = lab["services"]["api"]
    assert api["ports"] == ["127.0.0.1:8000:8000"]  # nunca em todas as interfaces
    assert all(v.endswith(":ro") for v in api["volumes"])
    target = lab["services"]["lab-target"]
    assert target["read_only"] is True and target["cap_drop"] == ["ALL"]
    assert "privileged" not in target and "volumes" not in target
    caddy = lab["services"]["caddy"]
    assert caddy["ports"] == ["127.0.0.1:8443:443"]  # só local no laboratório
    assert api["environment"]["PERIMETRO_ALLOW_LAB"] == "1"
    hook = lab["services"]["lab-webhook"]
    assert hook["networks"]["alerts"]["ipv4_address"] == "172.31.249.50"
    assert "profiles" not in hook and "secrets" not in hook
    for name in ("lab-idp", "lab-client", "lab-webhook"):
        svc = lab["services"][name]
        assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"], name
        assert svc["user"] == "10001:10001" and "ports" not in svc, name
        assert all(v.endswith(":ro") for v in svc.get("volumes", [])), name
    assert lab["services"]["lab-client"]["profiles"] == ["e2e"]
    for name in ("bff", "caddy"):
        assert all(v.endswith(":ro") for v in lab["services"][name]["volumes"]), name
    zap = lab["services"]["lab-zap"]
    assert zap["profiles"] == ["zap"]  # nunca arranca com a stack
    assert "@sha256:" in zap["image"]  # imagem de terceiros fixada por digest
    assert zap["read_only"] is True and zap["cap_drop"] == ["ALL"]
    assert zap["networks"] == ["edge"] and "ports" not in zap and "secrets" not in zap
    assert all(v.endswith(":ro") for v in zap["volumes"])


def test_vuln_worker_has_room_for_nuclei() -> None:
    # Medido no laboratório: 512 MB mata o nuclei por OOM (rc 137).
    assert SPEC["services"]["worker-vuln"]["mem_limit"] == "2g"


def test_core_zone_is_separated_from_scan_zone() -> None:
    for name in CORE:
        nets = _networks(SERVICES[name])
        assert "scan" not in nets, name  # nada da zona core na bridge filtrada dos workers
    assert _networks(SERVICES["postgres"]) == {"core"}
    assert _networks(SERVICES["db-init"]) == {"core"}
    assert _networks(SERVICES["processor"]) == {"core", "scan-broker"}
    assert _networks(SERVICES["orchestrator"]) == {"core", "core-dns", "scan-broker"}
    assert _networks(SERVICES["api"]) == {"core", "core-dns", "edge"}
    assert _networks(SERVICES["bff"]) == {"core", "edge"}
    assert _networks(SERVICES["caddy"]) == {"edge"}
    # Alertas: o único com saída própria, sem broker, sem zona de scan, sem edge.
    assert _networks(SERVICES["notifier"]) == {"core", "alerts"}
    assert "internal" not in SPEC["networks"]["alerts"]
    assert [n for n, svc in SERVICES.items() if "alerts" in _networks(svc)] == ["notifier"]
    # Feeds (ADR 0033): só o intel sai para os buscar, sem broker nem zona de scan.
    assert _networks(SERVICES["intel"]) == {"core", "feeds"}
    assert "internal" not in SPEC["networks"]["feeds"]
    assert [n for n, svc in SERVICES.items() if "feeds" in _networks(svc)] == ["intel"]
    assert "internal" not in SPEC["networks"]["edge"]  # ACME e IdP
    for name in WORKERS:
        assert "core" not in _networks(SERVICES[name])
    assert SPEC["networks"]["core"]["internal"] is True
    assert SPEC["networks"]["core-dns"]["internal"] is True


def test_each_secret_only_where_needed() -> None:
    holders: dict[str, set[str]] = {}
    for name, svc in SERVICES.items():
        for secret in svc.get("secrets", []):
            holders.setdefault(secret, set()).add(name)
    assert holders["kek"] == {"processor"}
    assert holders["signing_key"] == {"orchestrator"}
    assert holders["postgres_admin"] == {"postgres", "db-init"}
    assert holders["postgres_owner"] == {"db-init"}
    assert holders["broker_processor"] == {"processor"}
    assert holders["broker_orchestrator"] == {"orchestrator"}
    # A API sela os segredos dos webhooks (pública); só o notifier os abre (privada).
    assert SERVICES["api"]["secrets"] == ["postgres_app", "alert_public_key"]
    assert holders["alert_key"] == {"notifier"}
    assert holders["alert_public_key"] == {"api"}
    assert holders["smtp_password"] == {"notifier"}
    assert holders["hibp_key"] == {"intel"}
    assert set(SERVICES["notifier"]["secrets"]) == {"postgres_app", "alert_key", "smtp_password"}
    assert SERVICES["notifier"]["environment"]["PERIMETRO_DB_USER"] == "perimetro_app"
    assert holders["postgres_bff"] == {"db-init", "bff"}
    # Só o intel (e o db-init, que cria o papel) tem a palavra-passe do papel dos feeds.
    assert holders["postgres_intel"] == {"db-init", "intel"}
    assert SERVICES["intel"]["secrets"] == ["postgres_intel", "hibp_key"]
    assert SERVICES["intel"]["environment"]["PERIMETRO_DB_USER"] == "perimetro_intel"
    assert holders["bff_key"] == {"bff"}
    assert holders["oidc_client_secret"] == {"bff"}
    assert set(SERVICES["bff"]["secrets"]) == {"postgres_bff", "oidc_client_secret", "bff_key"}
    assert "secrets" not in SERVICES["caddy"]


def test_edge_chain_and_trusted_proxies() -> None:
    caddy, bff, api = SERVICES["caddy"], SERVICES["bff"], SERVICES["api"]
    caddy_ip = caddy["networks"]["edge"]["ipv4_address"]
    bff_edge = bff["networks"]["edge"]["ipv4_address"]
    bff_core = bff["networks"]["core"]["ipv4_address"]
    api_core = api["networks"]["core"]["ipv4_address"]
    # O Caddy só encaminha para o BFF; o BFF só confia no Caddy; a API só no BFF.
    assert caddy["environment"]["PERIMETRO_BFF_UPSTREAM"] == f"{bff_edge}:8080"
    assert bff["environment"]["PERIMETRO_TRUSTED_PROXY"] == caddy_ip
    assert api["environment"]["PERIMETRO_TRUSTED_PROXY"] == bff_core
    assert bff["environment"]["PERIMETRO_API_URL"] == f"http://{api_core}:8000"
    assert bff["environment"]["PERIMETRO_DB_USER"] == "perimetro_bff"
    caddyfile = (COMPOSE.parent / "caddy" / "Caddyfile").read_text()
    assert "reverse_proxy {$PERIMETRO_BFF_UPSTREAM" in caddyfile
    assert caddyfile.count("reverse_proxy") == 1
    assert "admin off" in caddyfile


def test_core_services_wait_for_schema() -> None:
    for name in ("api", "orchestrator", "processor", "notifier", "intel"):
        cond = SERVICES[name]["depends_on"]["db-init"]["condition"]
        assert cond == "service_completed_successfully", name


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_every_service_has_cpu_limit_and_priority(name: str) -> None:
    # CIS Docker 5.11/5.12 (docker-bench no CI): teto de CPU e prioridade explícita.
    svc = SERVICES[name]
    assert 0 < float(svc["cpus"]) <= 2.0
    assert svc["cpu_shares"] not in (0, 1024), "1024 é o valor por omissão do Docker"
    if name.startswith("worker-"):
        assert svc["cpu_shares"] < SERVICES["api"]["cpu_shares"], "scanners abaixo da API"


@pytest.mark.parametrize(("name", "port"), [("api", 8000), ("bff", 8080), ("caddy", 80)])
def test_http_services_have_healthchecks(name: str, port: int) -> None:
    test = SERVICES[name]["healthcheck"]["test"]
    assert test[0] == "CMD", "sem shell no healthcheck"
    assert f"127.0.0.1:{port}" in " ".join(test)


def test_gvisor_overlay_only_changes_the_worker_runtime() -> None:
    """O overlay opcional do gVisor muda o runtime dos workers e mais nada (ADR 0029)."""
    overlay = yaml.safe_load((COMPOSE.parent / "compose.gvisor.yaml").read_text())
    assert set(overlay) == {"x-gvisor", "services"}
    workers = {name for name in SPEC["services"] if name.startswith("worker-")}
    assert set(overlay["services"]) == workers
    broker_ip = SPEC["services"]["broker-scan"]["networks"]["scan-broker"]["ipv4_address"]
    expected = {"runtime": "runsc", "extra_hosts": [f"broker-scan:{broker_ip}"]}
    assert all(svc == expected for svc in overlay["services"].values())


def test_kms_overlay_only_reaches_the_processor() -> None:
    """O overlay do KMS (ADR 0041) dá o token e a rede do KMS só ao processador."""
    overlay = yaml.safe_load((COMPOSE.parent / "compose.kms.yaml").read_text())
    assert set(overlay["services"]) == {"processor"}
    proc = overlay["services"]["processor"]
    assert proc["networks"] == ["perimetro-kms"]
    assert overlay["networks"]["perimetro-kms"] == {"external": True}
    assert set(proc["secrets"]) == {"kms_token", "kms_ca"}
    env = proc["environment"]
    assert env["PERIMETRO_KMS_ADDR"].startswith("${PERIMETRO_KMS_ADDR:?")  # obrigatório
    assert "PERIMETRO_KMS_ALLOW_HTTP" not in env and "PERIMETRO_ALLOW_LAB" not in env


def test_idp_overlay_is_isolated_and_hardened() -> None:
    """IdP incluído (ADR 0044): a BD do Keycloak só na rede própria e interna; o
    Keycloak só alcança essa rede e a edge (onde o Caddy o encaminha); nenhum dos dois
    publica portas; imagens fixadas por digest; sem capacidades nem novos privilégios."""
    overlay = yaml.safe_load((COMPOSE.parent / "compose.idp.yaml").read_text())
    services = overlay["services"]
    assert set(services) == {"idp-db", "idp", "caddy", "api", "bff"}
    assert overlay["networks"]["idp"]["internal"] is True
    for name in ("idp-db", "idp"):
        svc = services[name]
        assert "@sha256:" in svc["image"]
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["user"] not in (None, "0", "0:0", "root")
        assert "ports" not in svc and not svc.get("privileged", False)
        assert svc.get("pids_limit") and svc.get("mem_limit")
        for volume in svc.get("volumes", []):
            assert "docker.sock" not in volume
    assert services["idp-db"]["read_only"] is True
    assert _networks(services["idp-db"]) == {"idp"}
    assert _networks(services["idp"]) == {"idp", "edge"}
    # O Keycloak lê os segredos só para leitura; a única escrita é a própria raiz.
    assert all(v.endswith(":ro") for v in services["idp"]["volumes"])
    # O Caddy só ganha o alias do site e o snippet de /idp/ (só leitura); continua a ser o
    # único com portas publicadas (as do compose.yaml).
    caddy = services["caddy"]
    assert set(caddy) == {"environment", "volumes", "networks"}
    assert caddy["volumes"] == ["./caddy/idp.caddy:/etc/caddy/idp.d/idp.caddy:ro"]
    # A API e o BFF só mudam o emissor (https) e esperam pelo IdP.
    for name in ("api", "bff"):
        issuer = services[name]["environment"]["PERIMETRO_OIDC_ISSUER"]
        assert issuer == "https://${PERIMETRO_SITE}/idp/realms/perimetro"


def test_idp_admin_console_is_not_published() -> None:
    snippet = (COMPOSE.parent / "caddy" / "idp.caddy").read_text()
    admin = snippet.index("@idp_admin path /idp/admin /idp/admin/*")
    assert snippet.index("error 404", admin) < snippet.index("handle /idp/*")
    caddyfile = (COMPOSE.parent / "caddy" / "Caddyfile").read_text()
    # O snippet entra antes do BFF e do painel, e a CSP do painel não se aplica ao
    # Keycloak (as páginas de login dele têm a sua).
    assert caddyfile.index("import /etc/caddy/idp.d/*.caddy") < caddyfile.index("@dinamico")
