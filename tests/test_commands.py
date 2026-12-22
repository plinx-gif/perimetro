import uuid
from pathlib import Path

import pytest

from perimetro.core import manifest as m
from perimetro.core.errors import InvalidTargetError
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.scanners import commands as c

MAN = m.build_manifest(
    key_id="orq-test",
    parameters=m.ScanParameters(rate_pps=50, top_ports=100, nuclei_tags=("cve",)),
    job_id=str(uuid.uuid4()),
    org_id=str(uuid.uuid4()),
    scope="exemplo.pt",
    targets=[
        m.Target(
            hostname="www.exemplo.pt",
            ip="81.92.200.10",
            state=S.ACTIVE,
            tools=(m.Tool.NMAP, m.Tool.NAABU, m.Tool.NUCLEI, m.Tool.HTTPX),
        ),
        m.Target(
            hostname="loja.exemplo.pt", ip="23.227.38.65", state=S.PASSIVE, tools=(m.Tool.HTTPX,)
        ),
    ],
)


def test_nmap_is_connect_scan_without_root():
    cmd = c.nmap_service_scan(MAN, "www.exemplo.pt", "81.92.200.10")
    assert "-sT" in cmd.argv and "-sS" not in cmd.argv
    assert cmd.argv[-1] == "81.92.200.10"


def test_naabu_connect_scan():
    cmd = c.naabu_ports(MAN, "www.exemplo.pt", "81.92.200.10")
    assert cmd.argv[cmd.argv.index("-s") + 1] == "c"


def test_nuclei_hardened_flags():
    argv = c.nuclei_scan(MAN, "www.exemplo.pt", "81.92.200.10").argv
    assert "-no-interactsh" in argv and "-disable-update-check" in argv
    assert "code" in argv[argv.index("-ept") + 1]
    assert "intrusive" in argv[argv.index("-etags") + 1]


def test_passive_target_cannot_be_port_scanned():
    with pytest.raises(InvalidTargetError):
        c.nmap_service_scan(MAN, "loja.exemplo.pt", "23.227.38.65")
    assert c.httpx_probe(MAN, "loja.exemplo.pt", "23.227.38.65").argv[0] == "httpx"


@pytest.mark.parametrize(
    ("host", "addr"),
    [
        ("www.exemplo.pt", "8.8.8.8"),
        ("evil.pt", "81.92.200.10"),
        ("www.exemplo.pt", "-oX"),
        ("www.exemplo.pt", "081.092.200.010"),
    ],
)
def test_targets_must_match_manifest(host, addr):
    with pytest.raises(InvalidTargetError):
        c.nmap_service_scan(MAN, host, addr)


def test_invalid_port():
    with pytest.raises(InvalidTargetError):
        c.nuclei_scan(MAN, "www.exemplo.pt", "81.92.200.10", port=70000)


def test_commands_use_signed_parameters():
    nmap = c.nmap_service_scan(MAN, "www.exemplo.pt", "81.92.200.10").argv
    assert nmap[nmap.index("--max-rate") + 1] == "50"
    ports = nmap[nmap.index("-p") + 1]
    assert ports.startswith("T:") and "--top-ports" not in nmap
    nuclei = c.nuclei_scan(MAN, "www.exemplo.pt", "81.92.200.10").argv
    assert nuclei[nuclei.index("-tags") + 1] == "cve"
    assert nuclei[nuclei.index("-t") + 1].endswith("/v10.5.3")


def test_nuclei_connects_to_revalidated_ip_without_dns():
    argv = c.nuclei_scan(MAN, "www.exemplo.pt", "81.92.200.10").argv
    assert argv[argv.index("-u") + 1] == "https://81.92.200.10:443"
    assert argv[argv.index("-H") + 1] == "Host: www.exemplo.pt"
    assert argv[argv.index("-sni") + 1] == "www.exemplo.pt"
    assert "-omit-raw" in argv
    # Sem salto silencioso do alvo após erros (falso negativo observado no laboratório).
    assert "-no-mhe" in argv
    assert argv[argv.index("-retries") + 1] == "2"


def test_nmap_ports_are_the_top_ones_plus_the_exposed_services(tmp_path: Path) -> None:
    """Como --top-ports N (por frequência no nmap-services), mais as portas dos serviços
    que não deviam estar expostos (ADR 0049), que o nmap não tem entre as mais comuns."""
    sample = Path(__file__).parent / "fixtures" / "nmap-services"
    top = c.top_tcp_ports(3, sample)
    assert top == (80, 23, 443)  # 53 é UDP e fica de fora
    ports = [int(p) for p in c.nmap_ports(3, sample).removeprefix("T:").split(",")]
    assert ports == sorted(set(ports))
    assert {80, 23, 443, 2375, 6379, 27017, 10250, 2379, 11211, 9200} <= set(ports)
    assert 22 not in ports  # não está entre as 3 primeiras nem é de um serviço do catálogo
    broken = tmp_path / "x"
    broken.write_text("lixo\nhttp\tporta/tcp\tx\n")
    assert c.top_tcp_ports(5, broken) == ()
