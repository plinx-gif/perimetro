"""Domínios parecidos registados por terceiros (fase 5, passo 5.3, ADR 0040)."""

from __future__ import annotations

import re

from perimetro.dnscheck import lookalike
from perimetro.dnscheck.checks import Report, check_lookalikes, family, run_all
from perimetro.dnscheck.lookup import Answer, Status

from .test_dnscheck import FakeDns

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def test_candidates_are_valid_registrable_names_and_never_the_original() -> None:
    names = lookalike.candidates("Exemplo.PT")
    assert names == lookalike.candidates("exemplo.pt")  # determinístico
    assert "exemplo.pt" not in names and len(names) == len(set(names))
    assert 0 < len(names) <= lookalike.MAX_CANDIDATES
    for name in names:
        assert all(LABEL.match(part) for part in name.split(".")), name
    # Primeiro o mesmo nome noutros sufixos, depois os erros de escrita.
    assert names[:3] == ["exemplo.com", "exemplo.com.pt", "exemplo.eu"]
    for typo in ("exmplo.pt", "exempllo.pt", "xeemplo.pt", "exemp1o.pt", "exemplo-pt.com"):
        assert typo in names, typo
    assert "exernplo.pt" in names  # "m" que vira "rn"
    assert "exempIo.pt" not in names  # nada fora do alfabeto do DNS (nem maiúsculas)


def test_candidates_cover_rn_and_multi_label_suffixes() -> None:
    names = lookalike.candidates("loja-modelo.com.pt")
    assert "loja-rnodelo.com.pt" in names and "loja-modelo.pt" in names
    assert all(n.endswith(tuple(lookalike._SUFFIXES)) for n in names)


def test_candidates_refuse_bad_input() -> None:
    assert lookalike.candidates("pt") == []
    assert lookalike.candidates("não é um domínio") == []
    assert lookalike.candidates("www.exemplo.pt")[0] == "exemplo.com"  # usa o registável


def test_registered_only_asks_dns_and_flags_mail() -> None:
    dns = FakeDns(
        {
            ("exemplo.com", "NS"): ("ns1.alheio.net",),
            ("exemplo.com", "MX"): ("mx.alheio.net",),
            ("exernplo.pt", "NS"): ("ns1.alheio.net",),
        }
    )
    found, conclusive = lookalike.registered(dns, ["exemplo.com", "exernplo.pt", "livre.pt"])
    assert found == {"exemplo.com": True, "exernplo.pt": False} and conclusive
    assert {t for _, t in dns.queries} == {"NS", "MX"}  # nunca A, nunca HTTP


def test_timeouts_keep_the_family_inconclusive() -> None:
    dns = FakeDns({("exemplo.com", "NS"): ("ns1.alheio.net",)}, error={"exemplo.eu"})
    report = Report()
    check_lookalikes("exemplo.pt", dns, report)
    assert [i.hostname for i in report.issues] == ["exemplo.com"]
    assert "parecido" not in report.conclusive


def test_issues_and_family() -> None:
    dns = FakeDns(
        {
            ("exemplo.com", "NS"): ("ns1.alheio.net",),
            ("exemplo.com", "MX"): ("mx.alheio.net",),
            ("exempl0.pt", "NS"): ("ns1.alheio.net",),
        }
    )
    report = run_all("exemplo.pt", [], dns)
    issues = {i.hostname: i for i in report.issues if i.rule.startswith("dns-parecido-")}
    assert issues["exemplo.com"].rule == "dns-parecido-com-email"
    assert issues["exemplo.com"].tier == "P2"
    assert issues["exempl0.pt"].rule == "dns-parecido-registado"
    assert issues["exempl0.pt"].tier == "P3"
    assert "parecido" in report.conclusive
    assert family("dns-parecido-com-email") == family("dns-parecido-registado") == "parecido"


def test_mx_timeout_still_reports_the_domain() -> None:
    class MxDown(FakeDns):
        def query(self, name: str, rdtype: str) -> Answer:
            if rdtype == "MX":
                return Answer(Status.ERROR)
            return super().query(name, rdtype)

    dns = MxDown({("exemplo.com", "NS"): ("ns1.alheio.net",)})
    found, conclusive = lookalike.registered(dns, ["exemplo.com"])
    assert found == {"exemplo.com": False} and not conclusive
