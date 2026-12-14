"""Parsers do httpx e do nuclei contra saída real e saída hostil."""

from __future__ import annotations

import json

import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.scanners.jsonl_parsers import parse_httpx, parse_nuclei, redact

IP = "81.92.200.10"


def _httpx(**over: object) -> bytes:
    row: dict[str, object] = {
        "host": IP,
        "port": "443",
        "scheme": "https",
        "status_code": 200,
        "title": "Loja",
        "webserver": "nginx/1.18.0",
        "tech": ["Nginx:1.18.0", "PHP"],
    }
    row.update(over)
    return json.dumps(row).encode()


def _nuclei(**over: object) -> dict[str, object]:
    row: dict[str, object] = {
        "template-id": "git-config",
        "info": {
            "name": "Git Configuration - Detect",
            "severity": "medium",
            "tags": ["config", "git", "exposure"],
            "classification": {"cve-id": None, "cvss-score": 5.3},
        },
        "ip": IP,
        "port": "443",
        "matched-at": f"https://{IP}:443/.git/config",
        "extracted-results": ["admin:Sup3rSecreta"],
    }
    row.update(over)
    return row


def _lines(*rows: dict[str, object]) -> bytes:
    return b"\n".join(json.dumps(r).encode() for r in rows)


def test_httpx_real_shape() -> None:
    (obs,) = parse_httpx(_httpx(), IP)
    assert (obs.port, obs.scheme, obs.status_code, obs.webserver) == (
        443,
        "https",
        200,
        "nginx/1.18.0",
    )
    assert obs.technologies == ("Nginx:1.18.0", "PHP")


def test_httpx_rejects_other_ip_and_bad_fields() -> None:
    with pytest.raises(ScanOutputError, match="fora do plano"):
        parse_httpx(_httpx(host="1.1.1.1"), IP)
    for bad in (
        {"scheme": "ftp"},
        {"status_code": 9999},
        {"status_code": "200"},
        {"port": "0"},
        {"tech": "PHP"},
        {"host": None},
    ):
        with pytest.raises(ScanOutputError):
            parse_httpx(_httpx(**bad), IP)


def test_httpx_strips_terminal_escapes_and_bidi() -> None:
    (obs,) = parse_httpx(_httpx(title="\x1b[31mAdmin\u202e\x07 painel"), IP)
    assert obs.title == "Admin painel"


def test_nuclei_real_shape_dedups_matchers_and_redacts() -> None:
    row = _nuclei()
    (m,) = parse_nuclei(_lines(row, row, row), IP)
    assert (m.template_id, m.severity, m.port, m.cvss_score) == ("git-config", "medium", 443, 5.3)
    assert m.tags == ("config", "git", "exposure")
    assert m.extracted == ("admi… (18 car.)",)
    assert "Sup3r" not in repr(m)


def test_nuclei_cves_are_validated_and_normalised() -> None:
    row = _nuclei(
        info={
            "name": "x",
            "severity": "critical",
            "classification": {"cve-id": ["cve-2021-41773", "CVE-1-1", "<script>"]},
        }
    )
    (m,) = parse_nuclei(_lines(row), IP)
    assert m.cves == ("CVE-2021-41773",)


def test_nuclei_hostile_url_is_dropped() -> None:
    (m,) = parse_nuclei(_lines(_nuclei(**{"matched-at": "javascript:alert(1)"})), IP)
    assert m.matched_at == ""


@pytest.mark.parametrize(
    "over",
    [
        {"ip": "10.0.0.1"},
        {"template-id": "../../etc/passwd"},
        {"template-id": "x" * 80},
        {"info": {"severity": "catastrófica"}},
        {"info": "texto"},
        {"info": {"severity": "low", "classification": {"cvss-score": 11}}},
        {"info": {"severity": "low", "classification": {"cvss-score": True}}},
        {"extracted-results": "não é lista"},
    ],
)
def test_nuclei_rejects_hostile_rows(over: dict[str, object]) -> None:
    with pytest.raises(ScanOutputError):
        parse_nuclei(_lines(_nuclei(**over)), IP)


def test_limits_and_malformed_json_fail_closed() -> None:
    with pytest.raises(ScanOutputError, match="JSON inválido"):
        parse_nuclei(b'{"template-id": ', IP)
    with pytest.raises(ScanOutputError):
        parse_nuclei(b"[" * 100_000 + b"]" * 100_000, IP)
    with pytest.raises(ScanOutputError, match="não é um objeto"):
        parse_httpx(b"[1, 2]", IP)
    with pytest.raises(ScanOutputError, match="demasiadas linhas"):
        parse_httpx(b"\n".join([_httpx()] * 65), IP)
    with pytest.raises(ScanOutputError, match="acima do limite"):
        parse_nuclei(b" " * (20 * 1024 * 1024 + 1), IP)


def test_ipv6_brackets_and_empty_output() -> None:
    v6 = "2001:4860:4860::8888"
    (obs,) = parse_httpx(_httpx(host=f"[{v6}]"), v6)
    assert obs.ip == v6
    assert parse_nuclei(b"\n\n", IP) == []


def test_redact_short_values() -> None:
    assert redact("abc") == "…"
    assert redact(None) == "…"
