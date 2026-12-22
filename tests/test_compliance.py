"""Mapeamento para a ISO 27001:2022 e o NIS2 (ADR 0037)."""

from __future__ import annotations

import pytest

from perimetro.reports.compliance import _BY_PREFIX, _BY_RULE, ISO, NIS2, mapping, summarize


@pytest.mark.parametrize(
    ("cve", "rule", "kev", "iso", "nis2"),
    [
        ("CVE-2024-21762", None, True, ("A.8.8", "A.5.7"), ("e",)),
        ("CVE-2021-44228", None, False, ("A.8.8",), ("e",)),
        (None, "segredo-stripe", False, ("A.5.17", "A.8.12", "A.8.25"), ("i", "e")),
        (None, "dns-dmarc-em-falta", False, ("A.5.14", "A.8.21"), ("j", "g")),
        (None, "dns-subdominio-takeover", False, ("A.8.9", "A.5.23", "A.8.21"), ("i", "g")),
        (None, "tls-versao-antiga", False, ("A.8.24", "A.8.21"), ("h",)),
        (None, "servico-exposto-redis", False, ("A.8.20", "A.8.21", "A.8.22"), ("a", "g")),
        (None, "origem-exposta", False, ("A.8.20", "A.8.21", "A.8.9"), ("a", "g")),
        (None, "template-qualquer", False, ("A.8.8", "A.8.9"), ("e", "g")),
        (None, None, False, ("A.8.8", "A.8.9"), ("e", "g")),
    ],
)
def test_mapping(
    cve: str | None, rule: str | None, kev: bool, iso: tuple[str, ...], nis2: tuple[str, ...]
) -> None:
    found = mapping(cve, rule, kev)
    assert (found.iso, found.nis2) == (iso, nis2)


def test_every_reference_exists() -> None:
    every = [*_BY_RULE.values(), *(m for _, m in _BY_PREFIX)]
    for found in every:
        assert set(found.iso) <= set(ISO)
        assert set(found.nis2) <= set(NIS2)


def test_texts_for_csv() -> None:
    found = mapping(None, "dns-spf-permissivo")
    assert found.iso_text() == "A.5.14, A.8.21"
    assert found.nis2_text() == "21.º(2)(j), 21.º(2)(g)"


def test_summary_orders_by_worst_tier_then_count() -> None:
    out = summarize(
        [
            ("CVE-2024-21762", None, True, "P1"),
            (None, "dns-dmarc-em-falta", False, "P2"),
            (None, "dns-spf-em-falta", False, "P3"),
            (None, "http-csp-em-falta", False, "P4"),
        ]
    )
    assert (out[0].control, out[0].worst_tier) == ("A.5.7", "P1") or out[0].control == "A.8.8"
    email = next(s for s in out if s.control == "A.5.14")
    assert (email.open_findings, email.worst_tier) == (2, "P2")
    nis_j = next(s for s in out if s.control == "21.º(2)(j)")
    assert nis_j.framework == "NIS2" and nis_j.open_findings == 2
    assert [s.worst_tier for s in out] == sorted(s.worst_tier for s in out)
    assert summarize([]) == []
