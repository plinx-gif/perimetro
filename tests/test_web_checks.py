"""Verificações de TLS e cabeçalhos HTTP (fase 2, passo 2.3)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.intel.scoring import NonCveRule
from perimetro.scanners.jsonl_parsers import HttpObservation, TlsInfo, parse_httpx
from perimetro.scanners.web_checks import evaluate, hostname_matches, hsts_max_age

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
IP = "81.92.200.10"
GOOD_HEADERS = {
    "strict_transport_security": "max-age=31536000; includeSubDomains",
    "content_security_policy": "default-src 'self'",
}


def _tls(**over: object) -> TlsInfo:
    base: dict[str, object] = {
        "version": "tls13",
        "not_after": NOW + timedelta(days=90),
        "self_signed": False,
        "subject_cn": "www.exemplo.pt",
        "subject_an": ("www.exemplo.pt", "exemplo.pt"),
        "issuer_cn": "R11",
    }
    base.update(over)
    return TlsInfo(**base)


def _obs(
    tls: TlsInfo | None = None, headers: dict[str, str] | None = None, status: int = 200
) -> HttpObservation:
    return HttpObservation(
        ip=IP,
        port=443,
        scheme="https",
        status_code=status,
        title="",
        webserver="",
        technologies=(),
        tls=tls or _tls(),
        headers=GOOD_HEADERS if headers is None else headers,
    )


def _rules(obs: HttpObservation, host: str = "www.exemplo.pt") -> list[str]:
    return sorted(i.rule for i in evaluate(obs, host, NOW))


def test_healthy_site_has_no_issues() -> None:
    assert _rules(_obs()) == []


@pytest.mark.parametrize(
    ("tls", "rule", "rule_class"),
    [
        (
            _tls(not_after=NOW - timedelta(seconds=1)),
            "tls-certificado-expirado",
            NonCveRule.CERT_EXPIRED,
        ),
        (
            _tls(not_after=NOW + timedelta(days=29)),
            "tls-certificado-a-expirar",
            NonCveRule.INSECURE_CONFIG,
        ),
        (_tls(self_signed=True), "tls-certificado-autoassinado", NonCveRule.INSECURE_CONFIG),
        (
            _tls(subject_an=("outro.pt",), subject_cn="outro.pt"),
            "tls-nome-nao-coincide",
            NonCveRule.INSECURE_CONFIG,
        ),
        (_tls(version="tls10"), "tls-versao-antiga", NonCveRule.INSECURE_CONFIG),
        (_tls(version="tls11"), "tls-versao-antiga", NonCveRule.INSECURE_CONFIG),
    ],
)
def test_each_tls_problem_is_reported(tls: TlsInfo, rule: str, rule_class: NonCveRule) -> None:
    issues = evaluate(_obs(tls), "www.exemplo.pt", NOW)
    assert [(i.rule, i.rule_class) for i in issues] == [(rule, rule_class)]


def test_expiry_boundaries() -> None:
    assert _rules(_obs(_tls(not_after=NOW + timedelta(days=31)))) == []
    assert _rules(_obs(_tls(not_after=NOW + timedelta(days=30)))) == ["tls-certificado-a-expirar"]
    assert _rules(_obs(_tls(not_after=NOW))) == ["tls-certificado-expirado"]


def test_expiry_warning_escalates_in_the_last_week() -> None:
    """Aviso antecipado (ADR 0047): P3 a 30 dias, P2 (como expirado) a 7 dias."""

    def kind(days: int) -> NonCveRule:
        (issue,) = evaluate(_obs(_tls(not_after=NOW + timedelta(days=days))), "www.exemplo.pt", NOW)
        return issue.rule_class

    assert kind(30) is NonCveRule.INSECURE_CONFIG
    assert kind(8) is NonCveRule.INSECURE_CONFIG
    assert kind(7) is NonCveRule.CERT_EXPIRED
    assert kind(1) is NonCveRule.CERT_EXPIRED


@pytest.mark.parametrize(
    ("host", "names", "ok"),
    [
        ("www.exemplo.pt", ("www.exemplo.pt",), True),
        ("WWW.Exemplo.pt.", ("www.exemplo.pt",), True),
        ("loja.exemplo.pt", ("*.exemplo.pt",), True),
        ("exemplo.pt", ("*.exemplo.pt",), False),  # o asterisco não cobre o domínio
        ("a.b.exemplo.pt", ("*.exemplo.pt",), False),  # nem dois rótulos
        ("exemplo.pt", ("*.pt",), False),  # nem um domínio de topo
        ("xexemplo.pt", ("*exemplo.pt",), False),
        ("www.exemplo.pt", (), False),
        ("www.exemplo.pt.evil.com", ("www.exemplo.pt",), False),
    ],
)
def test_hostname_matching_follows_rfc6125(host: str, names: tuple[str, ...], ok: bool) -> None:
    assert hostname_matches(host, names) is ok


@pytest.mark.parametrize(
    ("value", "age"),
    [
        ("max-age=31536000", 31536000),
        ('max-age="63072000"; includeSubDomains; preload', 63072000),
        ("includeSubDomains; MAX-AGE=10", 10),
        ("max-age=0", 0),
        ("includeSubDomains", None),
        ("max-age=abc", None),
        ("xmax-age=100", None),
    ],
)
def test_hsts_parsing(value: str, age: int | None) -> None:
    assert hsts_max_age(value) == age


def test_missing_or_weak_headers() -> None:
    assert _rules(_obs(headers={})) == ["http-csp-em-falta", "http-hsts-em-falta"]
    weak = {**GOOD_HEADERS, "strict_transport_security": "max-age=300"}
    assert _rules(_obs(headers=weak)) == ["http-hsts-em-falta"]
    # Erros do servidor não geram achados de cabeçalhos (a página pode ser outra).
    assert _rules(_obs(headers={}, status=502)) == []
    # CSP só se exige a páginas servidas (2xx); HSTS a qualquer resposta HTTPS < 500.
    assert _rules(_obs(headers={}, status=404)) == ["http-hsts-em-falta"]


def test_plain_http_has_no_tls_or_hsts_issues() -> None:
    obs = HttpObservation(IP, 80, "http", 200, "", "", (), None, {"content_security_policy": "x"})
    assert evaluate(obs, "www.exemplo.pt", NOW) == []


# --- Parser: TLS e cabeçalhos vindos de um worker não confiável ---------------------


def _line(**over: object) -> bytes:
    row: dict[str, object] = {
        "host": IP,
        "port": "443",
        "scheme": "https",
        "status_code": 200,
        "tls": {
            "probe_status": True,
            "tls_version": "tls12",
            "self_signed": False,
            "not_after": "2027-03-01T00:00:00Z",
            "subject_cn": "www.exemplo.pt",
            "subject_an": ["WWW.exemplo.pt", 7, "\u202eevil"],
            "issuer_cn": "R11",
        },
        "header": {
            "strict_transport_security": "max-age=31536000",
            "set_cookie": "sessao=segredo-do-cliente",
            "content_security_policy": "default-src 'self'\u001b[31m",
        },
    }
    row.update(over)
    return json.dumps(row).encode()


def test_parser_keeps_only_needed_headers_and_clean_names() -> None:
    (obs,) = parse_httpx(_line(), IP)
    assert obs.tls is not None
    assert obs.tls.version == "tls12"
    assert obs.tls.not_after == datetime(2027, 3, 1, tzinfo=UTC)
    assert obs.tls.subject_an == ("www.exemplo.pt", "evil")  # sem não-strings nem bidi
    assert set(obs.headers) == {"strict_transport_security", "content_security_policy"}
    assert "\u001b" not in obs.headers["content_security_policy"]  # sem ANSI
    assert "segredo" not in repr(obs)  # cookies do cliente não são guardados


@pytest.mark.parametrize(
    "bad",
    [
        {"tls": "tls13"},
        {"tls": {"tls_version": "tls99", "not_after": "2027-01-01T00:00:00Z"}},
        {"tls": {"tls_version": "tls13", "not_after": "amanhã"}},
        {"tls": {"tls_version": "tls13", "not_after": "2027-01-01T00:00:00Z", "subject_an": "x"}},
        {
            "tls": {
                "tls_version": "tls13",
                "not_after": "2027-01-01T00:00:00Z",
                "self_signed": "sim",
            }
        },
        {"header": ["strict_transport_security"]},
    ],
)
def test_parser_rejects_malformed_tls_or_headers(bad: dict[str, object]) -> None:
    with pytest.raises(ScanOutputError):
        parse_httpx(_line(**bad), IP)


def test_failed_tls_probe_is_not_a_finding_source() -> None:
    (obs,) = parse_httpx(_line(tls={"probe_status": False}), IP)
    assert obs.tls is None
