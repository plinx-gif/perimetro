import ipaddress

import pytest

from perimetro.core.errors import InvalidDomainError
from perimetro.core.netpolicy import AuthorizationState as S
from perimetro.core.netpolicy import ScopePolicy, decide, is_forbidden_ip

ip = ipaddress.ip_address
POLICY = ScopePolicy(
    verified_scope="exemplo.pt",
    declared_networks=(ipaddress.ip_network("81.92.200.0/24"),),
    excluded_hostnames=frozenset({"legado.exemplo.pt"}),
    shared_networks=(ipaddress.ip_network("104.16.0.0/13"),),
)


@pytest.mark.parametrize(
    "addr",
    [
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "100.64.0.1",
        "100.100.100.200",
        "192.0.2.10",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fd00:ec2::254",
        "fc00::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ],
)
def test_forbidden_ips(addr):
    assert is_forbidden_ip(ip(addr))


@pytest.mark.parametrize("addr", ["8.8.8.8", "81.92.200.10", "2a00:1450:4003:80f::200e"])
def test_public_ips_allowed(addr):
    assert not is_forbidden_ip(ip(addr))


def test_txt_does_not_authorize_victim_ip():
    # Vetor 1: atacante verifica o domínio e aponta-o para o IP de uma vítima.
    d = decide(POLICY, "www.exemplo.pt", ip("8.8.8.8"))
    assert d.state is S.PASSIVE


def test_declared_network_is_active():
    assert decide(POLICY, "www.exemplo.pt", ip("81.92.200.10")).state is S.ACTIVE


def test_confirmed_ptr_in_scope_is_active():
    d = decide(POLICY, "www.exemplo.pt", ip("8.8.4.4"), confirmed_ptr_names=["srv1.exemplo.pt"])
    assert d.state is S.ACTIVE


def test_ptr_outside_scope_is_passive():
    d = decide(POLICY, "www.exemplo.pt", ip("8.8.4.4"), confirmed_ptr_names=["dns.google"])
    assert d.state is S.PASSIVE


def test_out_of_scope_hostname():
    assert decide(POLICY, "exemplo.pt.evil.com", ip("81.92.200.10")).state is S.NONE
    assert decide(POLICY, "mauexemplo.pt", ip("81.92.200.10")).state is S.NONE


def test_exclusions_win():
    assert decide(POLICY, "x.legado.exemplo.pt", ip("81.92.200.10")).state is S.NONE


def test_private_ip_is_none_even_if_declared_scope():
    assert decide(POLICY, "intra.exemplo.pt", ip("10.1.2.3")).state is S.NONE


def test_shared_cname_never_active():
    d = decide(POLICY, "loja.exemplo.pt", ip("81.92.200.10"), cname_chain=["loja.myshopify.com."])
    assert d.state is S.PASSIVE


def test_shared_network_never_active():
    d = decide(POLICY, "www.exemplo.pt", ip("104.18.1.1"), confirmed_ptr_names=["www.exemplo.pt"])
    assert d.state is S.PASSIVE


def test_cname_out_of_scope_is_passive():
    d = decide(POLICY, "portal.exemplo.pt", ip("81.92.200.10"), cname_chain=["app.fornecedor.com"])
    assert d.state is S.PASSIVE


def test_lab_mode_requires_explicit_networks():
    with pytest.raises(ValueError):
        ScopePolicy(verified_scope="lab.exemplo.pt", lab_mode=True)
    lab = ScopePolicy(
        verified_scope="lab.exemplo.pt",
        lab_mode=True,
        lab_networks=(ipaddress.ip_network("172.30.0.0/24"),),
    )
    assert decide(lab, "juice.lab.exemplo.pt", ip("172.30.0.5")).state is S.ACTIVE
    assert decide(lab, "juice.lab.exemplo.pt", ip("169.254.169.254")).state is S.NONE


@pytest.mark.parametrize(
    "net", ["10.0.0.0/24", "8.0.0.0/5", "0.0.0.0/0", "1.0.0.0/8", "2001:db8::/48", "2000::/3"]
)
def test_declared_networks_must_be_public_and_small(net):
    with pytest.raises(ValueError):
        ScopePolicy(verified_scope="exemplo.pt", declared_networks=(ipaddress.ip_network(net),))


@pytest.mark.parametrize(
    "kw",
    [
        dict(verified_scope="gov.pt"),
        dict(verified_scope="Exemplo.PT"),
        dict(verified_scope="exemplo.pt", excluded_hostnames=frozenset({"Legado.exemplo.pt"})),
    ],
)
def test_policy_inputs_validated(kw):
    with pytest.raises((ValueError, InvalidDomainError)):
        ScopePolicy(**kw)
