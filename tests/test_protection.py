"""WAF/CDN à frente do site e origem exposta (ADR 0036): funções puras e parser."""

from __future__ import annotations

import json

import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.scanners.jsonl_parsers import HttpObservation, parse_httpx
from perimetro.scanners.protection import Seen, exposed_origins, protection

CDN_IP, ORIGIN_IP, OTHER_IP = "104.16.1.1", "81.92.200.10", "81.92.200.11"


def obs(ip: str, title: str = "Exemplo, Lda", body: str = "", **kw: object) -> HttpObservation:
    base: dict[str, object] = {
        "ip": ip,
        "port": 443,
        "scheme": "https",
        "status_code": 200,
        "title": title,
        "webserver": "",
        "technologies": (),
        "body_hash": body,
    }
    base.update(kw)
    return HttpObservation(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kw", "vendor"),
    [
        ({"cdn_name": "cloudflare", "cdn_type": "waf"}, "cloudflare"),
        ({"cdn_name": "fastly", "cdn_type": "cdn"}, "fastly"),
        ({"cdn_name": "aws", "cdn_type": "cloud"}, None),  # nuvem não é proteção
        ({"headers": {"cf_ray": "8a1b-LIS"}}, "cloudflare"),
        ({"headers": {"server": "AkamaiGHost"}}, "akamai"),
        ({"headers": {"x_sucuri_id": "1"}}, "sucuri"),
        ({"headers": {"via": "1.1 abc.cloudfront.net (CloudFront)"}}, "cloudfront"),
        ({"headers": {"x_azure_ref": "0abc"}}, "azure front door"),
        ({"headers": {"server": "nginx"}}, None),
        ({}, None),
    ],
)
def test_protection_by_ip_list_or_headers(kw: dict[str, object], vendor: str | None) -> None:
    assert protection(obs(CDN_IP, **kw)) == vendor


FRONT = Seen("www.exemplo.pt", obs(CDN_IP, body="-99", cdn_name="cloudflare", cdn_type="waf"))


def test_same_body_on_another_ip_is_the_origin() -> None:
    origin = Seen("origem.exemplo.pt", obs(ORIGIN_IP, title="outro", body="-99"))
    (found,) = exposed_origins([FRONT, origin])
    assert found.origin is origin and found.by_hash and found.vendor == "cloudflare"


def test_same_specific_title_counts_but_generic_titles_do_not() -> None:
    origin = Seen("origem.exemplo.pt", obs(ORIGIN_IP, body="1"))
    (found,) = exposed_origins([FRONT, origin])
    assert not found.by_hash
    generic_front = Seen(
        FRONT.hostname, obs(CDN_IP, "Welcome to nginx!", cdn_name="x", cdn_type="cdn")
    )
    generic = Seen("a.exemplo.pt", obs(ORIGIN_IP, "Welcome to nginx!"))
    assert exposed_origins([generic_front, generic]) == []


def test_no_finding_without_a_front_or_for_errors_or_the_same_name() -> None:
    a = Seen("a.exemplo.pt", obs(ORIGIN_IP, body="-99"))
    b = Seen("b.exemplo.pt", obs(OTHER_IP, body="-99"))
    assert exposed_origins([a, b]) == []
    broken = Seen("origem.exemplo.pt", obs(ORIGIN_IP, body="-99", status_code=502))
    assert exposed_origins([FRONT, broken]) == []
    same_name = Seen(FRONT.hostname, obs(ORIGIN_IP, body="-99"))
    assert exposed_origins([FRONT, same_name]) == []


def _row(**kw: object) -> bytes:
    base: dict[str, object] = {"host": CDN_IP, "port": "443", "scheme": "https", "status_code": 200}
    base.update(kw)
    return json.dumps(base).encode()


def test_parser_reads_cdn_and_body_hash() -> None:
    (o,) = parse_httpx(
        _row(cdn=True, cdn_name="Cloudflare", cdn_type="waf", hash={"body_mmh3": "-1234"}),
        CDN_IP,
    )
    assert (o.cdn_name, o.cdn_type, o.body_hash) == ("cloudflare", "waf", "-1234")
    (o,) = parse_httpx(_row(cdn_name="cloudflare", cdn_type="waf"), CDN_IP)  # sem cdn=true
    assert (o.cdn_name, o.cdn_type) == ("", "")


@pytest.mark.parametrize(
    "kw",
    [
        {"cdn": True, "cdn_type": "proxy"},
        {"hash": "abc"},
        {"hash": {"body_mmh3": "12ab"}},
        {"hash": {"body_mmh3": 123}},
    ],
)
def test_parser_rejects_hostile_cdn_fields(kw: dict[str, object]) -> None:
    with pytest.raises(ScanOutputError):
        parse_httpx(_row(**kw), CDN_IP)
