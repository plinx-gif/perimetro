import json

import pytest

from perimetro.core.errors import FeedValidationError
from perimetro.intel.feeds import parse_epss_csv, parse_kev
from perimetro.intel.scoring import (
    Confidence,
    Exposure,
    FindingInput,
    NonCveRule,
    Weights,
    prioritize,
    sort_key,
)


def kev(entries, count=None):
    return json.dumps(
        {
            "catalogVersion": "2026.12.14",
            "dateReleased": "2026-12-14T00:00:00Z",
            "count": len(entries) if count is None else count,
            "vulnerabilities": [
                {"cveID": c, "dateAdded": "2026-03-02", "knownRansomwareCampaignUse": "Known"}
                for c in entries
            ],
        }
    ).encode()


def test_kev_valid():
    cat = parse_kev(kev(["CVE-2026-1234", "CVE-2025-99999"]))
    assert cat.count == 2


@pytest.mark.parametrize(
    "raw",
    [
        kev(["CVE-2026-1234"], count=5),
        kev(["CVE-2026-1234", "CVE-2026-1234"]),
        kev(["CVE-26-1"]),
        b"{}",
        b"not json",
        kev([]),
    ],
)
def test_kev_invalid(raw):
    with pytest.raises(FeedValidationError):
        parse_kev(raw)


def test_kev_anomalous_drop():
    with pytest.raises(FeedValidationError, match="perdeu"):
        parse_kev(kev([f"CVE-2026-{i:04d}" for i in range(1000, 1090)]), previous_count=100)


EPSS = b"#model_version:v2025.03.14,score_date:2026-12-14T00:00:00+0000\ncve,epss,percentile\nCVE-2026-1234,0.94,0.99\nCVE-2026-0001,0.001,0.1\n"


def test_epss_valid():
    assert parse_epss_csv(EPSS) == {"CVE-2026-1234": 0.94, "CVE-2026-0001": 0.001}


@pytest.mark.parametrize(
    "raw",
    [
        b"cve,epss\nCVE-2026-1,0.1\n",
        EPSS.replace(b"0.94", b"1.5"),
        EPSS.replace(b"0.94", b"nan"),
        EPSS.replace(b"CVE-2026-1234", b"=cmd()"),
        b"\xff\xfe",
    ],
)
def test_epss_invalid(raw):
    with pytest.raises(FeedValidationError):
        parse_epss_csv(raw)


def f(**kw):
    base = dict(cve="CVE-2026-1234", exposure=Exposure.WEB, confidence=Confidence.DETECTED)
    base.update(kw)
    return FindingInput(**base)


def test_kev_always_p1_even_with_low_score():
    p = prioritize(
        f(in_kev=True, epss=0.0, cvss=2.0, asset_criticality=0.0, confidence=Confidence.POTENTIAL)
    )
    assert p.tier == "P1" and p.needs_confirmation
    assert any("KEV" in r for r in p.rationale)


def test_tiers():
    assert prioritize(f(epss=0.5, cvss=5.0)).tier == "P2"
    assert prioritize(f(epss=0.5, cvss=5.0, internet_exposed=False)).tier == "P4"
    assert prioritize(f(epss=0.01, cvss=9.8)).tier == "P3"
    assert prioritize(f(epss=0.01, cvss=4.0)).tier == "P4"
    assert prioritize(f(cve=None, non_cve_rule=NonCveRule.ADMIN_NO_AUTH)).tier == "P1"
    assert prioritize(f(cve=None, non_cve_rule=NonCveRule.CERT_EXPIRED)).tier == "P2"


def test_ordering():
    ps = [
        prioritize(f(epss=0.01, cvss=9.8)),
        prioritize(f(in_kev=True)),
        prioritize(f(epss=0.9, cvss=9.0)),
        prioritize(f(epss=0.2, cvss=5.0)),
    ]
    tiers = [p.tier for p in sorted(ps, key=sort_key)]
    assert tiers == ["P1", "P2", "P2", "P3"]
    p2 = sorted(ps, key=sort_key)[1:3]
    assert p2[0].score >= p2[1].score


@pytest.mark.parametrize(
    "kw", [dict(epss=1.2), dict(cvss=11.0), dict(asset_criticality=-0.1), dict(cve=None)]
)
def test_input_validation(kw):
    with pytest.raises(ValueError):
        f(**kw)


def test_weights_validation():
    with pytest.raises(ValueError):
        Weights(epss=0.9, cvss=0.9, exposure=0, criticality=0)


def test_template_rules_without_cve_have_fixed_tiers() -> None:
    assert prioritize(f(cve=None, non_cve_rule=NonCveRule.SENSITIVE_FILE)).tier == "P1"
    assert prioritize(f(cve=None, non_cve_rule=NonCveRule.INSECURE_CONFIG)).tier == "P3"
    assert prioritize(f(cve=None, non_cve_rule=NonCveRule.HARDENING)).tier == "P4"
