"""Verificações de DNS e email (ADR 0034): regras puras com um DNS falso."""

from __future__ import annotations

from collections.abc import Mapping

import dns.exception
import dns.resolver
import pytest

from perimetro.dnscheck import checks
from perimetro.dnscheck.checks import Report, family, run_all
from perimetro.dnscheck.lookup import Answer, DnsLookup, Status

D = "exemplo.pt"


class FakeDns:
    """Respostas por (nome, tipo). O que não estiver no mapa é NXDOMAIN; ``error``
    marca nomes que dão timeout."""

    def __init__(
        self,
        records: Mapping[tuple[str, str], tuple[str, ...]],
        *,
        nodata: set[str] | frozenset[str] = frozenset(),
        error: set[str] | frozenset[str] = frozenset(),
    ) -> None:
        self.records = dict(records)
        self.nodata = nodata
        self.error = error
        self.queries: list[tuple[str, str]] = []

    def query(self, name: str, rdtype: str) -> Answer:
        self.queries.append((name, rdtype))
        if name in self.error:
            return Answer(Status.ERROR)
        if (name, rdtype) in self.records:
            return Answer(Status.OK, self.records[(name, rdtype)])
        if name in self.nodata or any(n == name for n, _ in self.records):
            return Answer(Status.NODATA)
        return Answer(Status.NXDOMAIN)


GOOD = {
    (D, "TXT"): ("v=spf1 include:spf.protection.outlook.com -all", "google-site-verification=x"),
    ("spf.protection.outlook.com", "TXT"): ("v=spf1 ip4:40.92.0.0/15 -all",),
    (f"_dmarc.{D}", "TXT"): ("v=DMARC1; p=reject; rua=mailto:dmarc@exemplo.pt",),
    (D, "MX"): ("exemplo-pt.mail.protection.outlook.com",),
    (f"selector1._domainkey.{D}", "TXT"): ("v=DKIM1; k=rsa; p=MIIBIjANBg",),
    (f"_mta-sts.{D}", "TXT"): ("v=STSv1; id=20261201",),
    (f"_smtp._tls.{D}", "TXT"): ("v=TLSRPTv1; rua=mailto:tls@exemplo.pt",),
    (D, "DS"): ("12345 13 2 ABCDEF",),
    (D, "CAA"): ('0 issue "letsencrypt.org"',),
}


def rules(report: Report) -> dict[str, str]:
    return {i.rule: i.tier for i in report.issues}


def test_well_configured_domain_has_no_issues() -> None:
    report = run_all(D, [f"www.{D}"], FakeDns(GOOD))
    assert report.issues == []
    assert report.conclusive >= {"spf", "dmarc", "dkim", "mta-sts", "dnssec", "caa", "takeover"}


def test_bare_domain_with_mail() -> None:
    dns_ = FakeDns({(D, "MX"): ("mx.exemplo.pt",)}, nodata={D})
    assert rules(run_all(D, [], dns_)) == {
        "dns-spf-em-falta": "P3",
        "dns-dmarc-em-falta": "P2",
        "dns-dkim-nao-encontrado": "P4",
        "dns-mta-sts-em-falta": "P4",
        "dns-dnssec-inativo": "P4",
        "dns-caa-em-falta": "P4",
    }


def test_domain_without_mail_is_not_asked_for_dkim_or_mta_sts() -> None:
    report = run_all(D, [], FakeDns({}, nodata={D}))
    assert "dns-dkim-nao-encontrado" not in rules(report)
    assert "dns-mta-sts-em-falta" not in rules(report)
    assert {"dkim", "mta-sts"} <= report.conclusive  # nada a pedir conta como verificado
    assert "dns-dmarc-em-falta" in rules(report)  # spoofing continua possível


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        ("v=spf1 +all", "dns-spf-permissivo"),
        ("v=spf1 a mx ?all", "dns-spf-permissivo"),
        ("v=spf1 a mx all", "dns-spf-permissivo"),
        ("v=spf1 ip4:81.92.200.10", "dns-spf-sem-all"),
    ],
)
def test_spf_policies(spf: str, expected: str) -> None:
    dns_ = FakeDns({**GOOD, (D, "TXT"): (spf,)})
    assert expected in rules(run_all(D, [], dns_))


def test_spf_redirect_is_a_valid_ending() -> None:
    dns_ = FakeDns(
        {
            **GOOD,
            (D, "TXT"): ("v=spf1 redirect=_spf.exemplo.pt",),
            ("_spf.exemplo.pt", "TXT"): ("v=spf1 -all",),
        }
    )
    assert rules(run_all(D, [], dns_)) == {}


def test_two_spf_records_are_a_permanent_error() -> None:
    dns_ = FakeDns({**GOOD, (D, "TXT"): ("v=spf1 -all", "v=spf1 mx -all")})
    assert rules(run_all(D, [], dns_))["dns-spf-varios-registos"] == "P2"


def test_spf_lookup_limit_follows_includes() -> None:
    includes = " ".join(f"include:i{n}.exemplo.pt" for n in range(4))
    records = {**GOOD, (D, "TXT"): (f"v=spf1 {includes} -all",)}
    for n in range(4):  # cada include tem mais 2 consultas: 4 + 4*2 = 12 > 10
        records[(f"i{n}.exemplo.pt", "TXT")] = ("v=spf1 a mx -all",)
    assert "dns-spf-demasiadas-consultas" in rules(run_all(D, [], FakeDns(records)))
    records[(D, "TXT")] = ("v=spf1 include:i0.exemplo.pt include:i1.exemplo.pt -all",)
    assert "dns-spf-demasiadas-consultas" not in rules(run_all(D, [], FakeDns(records)))


def test_spf_include_loop_is_bounded() -> None:
    dns_ = FakeDns({**GOOD, (D, "TXT"): ("v=spf1 include:exemplo.pt -all",)})
    report = run_all(D, [], dns_)
    assert sum(1 for q in dns_.queries if q == (D, "TXT")) <= checks.SPF_MAX_QUERIES + 1
    assert "spf" in report.conclusive


@pytest.mark.parametrize(
    ("dmarc", "expected"),
    [
        ("v=DMARC1; p=none; rua=mailto:x@exemplo.pt", {"dns-dmarc-sem-protecao": "P3"}),
        ("v=DMARC1; p=quarantine; pct=20; rua=mailto:x@exemplo.pt", {"dns-dmarc-parcial": "P4"}),
        ("v=DMARC1; p=reject", {"dns-dmarc-sem-relatorios": "P4"}),
        ("v=DMARC1; p=reject; rua=mailto:x@exemplo.pt", {}),
        ("texto qualquer", {"dns-dmarc-em-falta": "P2"}),
    ],
)
def test_dmarc_policies(dmarc: str, expected: dict[str, str]) -> None:
    dns_ = FakeDns({**GOOD, (f"_dmarc.{D}", "TXT"): (dmarc,)})
    assert rules(run_all(D, [], dns_)) == expected


def test_timeouts_never_create_or_close_findings() -> None:
    dns_ = FakeDns({}, error={D, f"_dmarc.{D}"})
    report = run_all(D, [], dns_)
    assert not {"spf", "dmarc", "mx", "dnssec", "caa"} & report.conclusive
    assert report.issues == []


def test_takeover_on_azure_nxdomain_is_p1() -> None:
    host = f"app.{D}"
    dns_ = FakeDns({**GOOD, (host, "CNAME"): ("exemplo-antigo.azurewebsites.net",)})
    report = run_all(D, [host, f"www.{D}"], dns_)
    issue = next(i for i in report.issues if i.rule == "dns-subdominio-takeover")
    assert issue.tier == "P1" and issue.hostname == host
    assert "exemplo-antigo.azurewebsites.net" in issue.detail
    assert "takeover" in report.conclusive


def test_cname_to_unregistered_domain_is_p1_and_unknown_dangling_is_p3() -> None:
    free, gone = f"loja.{D}", f"blog.{D}"
    dns_ = FakeDns(
        {
            **GOOD,
            (free, "CNAME"): ("shop.dominio-expirado-xyz.com",),
            (gone, "CNAME"): ("antigo.fornecedor.com",),
            ("fornecedor.com", "NS"): ("ns1.fornecedor.com",),
        }
    )
    found = {(i.rule, i.hostname, i.tier) for i in run_all(D, [free, gone], dns_).issues}
    assert found == {
        ("dns-cname-dominio-livre", free, "P1"),
        ("dns-cname-pendente", gone, "P3"),
    }


def test_live_cname_is_not_dangling() -> None:
    host = f"app.{D}"
    dns_ = FakeDns(
        {
            **GOOD,
            (host, "CNAME"): ("vivo.azurewebsites.net",),
            ("vivo.azurewebsites.net", "A"): ("20.1.2.3",),
        }
    )
    assert run_all(D, [host], dns_).issues == []


def test_takeover_timeout_is_inconclusive() -> None:
    host = f"app.{D}"
    dns_ = FakeDns(GOOD, error={host})
    report = run_all(D, [host], dns_)
    assert "takeover" not in report.conclusive


def test_cname_chain_is_bounded() -> None:
    records = {**GOOD}
    for n in range(20):
        records[(f"c{n}.{D}", "CNAME")] = (f"c{n + 1}.{D}",)
    dns_ = FakeDns(records)
    run_all(D, [f"c0.{D}"], dns_)
    assert sum(1 for q in dns_.queries if q[1] == "CNAME") <= 8


def test_every_rule_has_a_family_and_an_executive_action() -> None:
    from perimetro.reports.executive import RULE_ACTIONS

    dns_ = FakeDns({(D, "MX"): ("mx.exemplo.pt",)}, nodata={D})
    produced = {i.rule for i in run_all(D, [], dns_).issues}
    produced |= {
        "dns-spf-varios-registos",
        "dns-spf-permissivo",
        "dns-spf-sem-all",
        "dns-spf-demasiadas-consultas",
        "dns-dmarc-sem-protecao",
        "dns-dmarc-parcial",
        "dns-dmarc-sem-relatorios",
        "dns-subdominio-takeover",
        "dns-cname-dominio-livre",
        "dns-cname-pendente",
    }
    for rule in produced:
        assert family(rule) is not None, rule
        assert rule in RULE_ACTIONS, rule
        assert len(rule) <= 64


def test_dns_lookup_maps_resolver_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    lookup = DnsLookup(["127.0.0.1"], timeout=0.1)

    def raise_(exc: Exception) -> object:
        def f(*_a: object, **_k: object) -> object:
            raise exc

        return f

    monkeypatch.setattr(lookup._r, "resolve", raise_(dns.resolver.NXDOMAIN()))
    assert lookup.query(D, "TXT").status is Status.NXDOMAIN
    monkeypatch.setattr(lookup._r, "resolve", raise_(dns.exception.Timeout()))
    assert lookup.query(D, "TXT").status is Status.ERROR
    monkeypatch.setattr(lookup._r, "resolve", raise_(dns.resolver.NoNameservers()))
    assert lookup.query(D, "TXT").status is Status.ERROR
    with pytest.raises(ValueError):
        DnsLookup([])
