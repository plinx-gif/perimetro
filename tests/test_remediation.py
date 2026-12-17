"""Catálogo de correções (fase 6, passo 6.3, ADR 0046). A validação com Caddy, nginx e
Apache reais está em deploy/tests/correcoes.sh (CI)."""

from __future__ import annotations

import re

import pytest

from perimetro.reports import compliance, remediation
from perimetro.reports.remediation import PLATFORMS, all_remedies, remedy_for


def test_every_rule_with_a_compliance_mapping_has_a_fix() -> None:
    mapped = set(compliance._BY_RULE)
    missing = mapped - remediation.KNOWN_RULES
    assert missing == set()


@pytest.mark.parametrize(
    "rule",
    [
        "dns-spf-em-falta",
        "dns-dmarc-sem-protecao",
        "dns-mta-sts-em-falta",
        "dns-subdominio-takeover",
        "tls-versao-antiga",
        "git-config",
        "segredo-aws-access-key",
    ],
)
def test_known_rules_get_a_rendered_fix(rule: str) -> None:
    fix = remedy_for(rule, None, kev=False, host="loja.exemplo.pt", dominio="exemplo.pt")
    assert fix is not None and fix.receitas
    text = fix.titulo + fix.nota + "".join(r.texto for r in fix.receitas)
    assert "{host}" not in text and "{dominio}" not in text
    assert "exemplo.pt" in text


def test_cves_get_the_generic_fix_and_kev_the_urgent_one() -> None:
    cve = remedy_for(None, "CVE-2024-1234", kev=False, host="h.pt", dominio="h.pt")
    kev = remedy_for(None, "CVE-2024-1234", kev=True, host="h.pt", dominio="h.pt")
    assert cve is not None and kev is not None and cve.titulo != kev.titulo
    assert "intrusão" in kev.titulo
    assert remedy_for("template-desconhecido", None, kev=False, host="h", dominio="d") is None
    assert remedy_for(None, None, kev=False, host="h", dominio="d") is None


def test_braces_of_server_configs_survive_the_substitution() -> None:
    fix = remedy_for("git-config", None, kev=False, host="w.exemplo.pt", dominio="exemplo.pt")
    assert fix is not None
    nginx = next(r for r in fix.receitas if r.plataforma == "nginx")
    assert nginx.texto == "location ~ /\\.(?!well-known/) {\n    return 404;\n}"
    caddy = next(r for r in fix.receitas if r.plataforma == "caddy")
    assert caddy.texto.startswith("w.exemplo.pt {\n")


def test_recipes_are_well_formed() -> None:
    for fix in all_remedies("w.exemplo.pt", "exemplo.pt"):
        assert fix.titulo and fix.titulo[0].isupper()
        platforms = [r.plataforma for r in fix.receitas]
        assert len(platforms) == len(set(platforms)), fix.titulo  # uma receita por plataforma
        for r in fix.receitas:
            assert r.plataforma in PLATFORMS
            assert r.texto == r.texto.strip("\n")
            # Só texto imprimível (o painel e o email mostram-no tal e qual).
            assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", r.texto)
            if r.comando:
                assert r.plataforma != "dns"


def test_unknown_platform_is_a_programming_error() -> None:
    with pytest.raises(ValueError, match="iis"):
        remediation._r("iis", "x")
