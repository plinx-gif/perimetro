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


def _networks(svc: dict[str, Any]) -> set[str]:
    nets = svc.get("networks", [])
    return set(nets)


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
    assert "ports" not in svc, "nenhuma porta publicada na zona de scan"
    for volume in svc.get("volumes", []):
        assert "docker.sock" not in volume
        writable_ok = name == "broker-scan" and volume == "broker-scan-data:/data"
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
    lab = yaml.safe_load((COMPOSE.parent / "lab" / "compose.lab.yaml").read_text())
    for name, svc in lab["services"].items():
        if name in ("lab-target", "resolver"):
            continue
        assert set(svc) == {"environment"}, name
        assert svc["environment"] == {"PERIMETRO_ALLOW_LAB": "1"}, name
    target = lab["services"]["lab-target"]
    assert target["read_only"] is True and target["cap_drop"] == ["ALL"]
    assert "privileged" not in target and "volumes" not in target


def test_vuln_worker_has_room_for_nuclei() -> None:
    # Medido no laboratório: 512 MB mata o nuclei por OOM (rc 137).
    assert SPEC["services"]["worker-vuln"]["mem_limit"] == "2g"
