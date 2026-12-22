"""Software em fim de vida com o catálogo do endoflife.date no código (fase 6, 6.4, ADR 0047)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from perimetro.intel import eol

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 17)


def _found(text: str) -> list[tuple[str, str, str]]:
    return [(f.product.key, f.version, f.cycle.name) for f in eol.find(text, TODAY)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("nginx 1.18.0", [("nginx", "1.18.0", "1.18")]),
        ("Nginx:1.18.0 PHP:7.4.3", [("nginx", "1.18.0", "1.18"), ("php", "7.4.3", "7.4")]),
        (
            "Apache httpd 2.2.34 cpe:/a:apache:http_server:2.2.34",
            [("apache-http-server", "2.2.34", "2.2")],
        ),
        ("Apache/2.2.15 (CentOS)", [("apache-http-server", "2.2.15", "2.2")]),
        ("PostgreSQL DB 9.6.24", [("postgresql", "9.6.24", "9.6")]),
        ("WordPress:4.6.1", [("wordpress", "4.6.1", "4.6")]),
        ("OpenSSL/1.0.2k-fips", [("openssl", "1.0.2k", "1.0.2")]),
    ],
)
def test_end_of_life_versions_are_found(text: str, expected: list[tuple[str, str, str]]) -> None:
    assert _found(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "nginx",  # sem versão: nada a dizer
        "nginx 1.30.1",  # ciclo com suporte
        "Apache httpd 2.4.62",
        "PHP/8.4.1",
        "MySQL 5.5.5-10.11.6-MariaDB",  # MariaDB que se anuncia como MySQL 5.5
        "Microsoft-IIS/10.0",  # fora do catálogo
        "nginx 9.99.1",  # versão que não existe: sem ciclo
    ],
)
def test_supported_or_unknown_versions_are_left_alone(text: str) -> None:
    assert _found(text) == []


def test_tier_depends_on_how_long_ago() -> None:
    (old,) = eol.find("Apache/2.2.34", TODAY)  # fim de vida em 2017
    assert eol.tier(old, TODAY) == "P2"
    (recent,) = eol.find("nginx 1.29.8", TODAY)  # fim de vida em 2026-05-13
    assert recent.since == date(2026, 5, 13)
    assert eol.tier(recent, TODAY) == "P3"
    # Antes da data de fim não é achado.
    assert eol.find("nginx 1.29.8", date(2026, 5, 12)) == []
    why = " ".join(eol.rationale(old))
    assert "backports" in why and "endoflife.date@" in why


def test_target_text_is_capped() -> None:
    assert eol.find("x" * eol.MAX_TEXT + " nginx 1.18.0", TODAY) == []


def test_catalog_is_pinned_and_regenerates_identically(tmp_path: Path) -> None:
    """O ficheiro no código é o que o gerador produz a partir do commit indicado: ninguém o
    edita à mão. Os .md de teste vêm do próprio JSON, em formato do endoflife.date."""
    data = json.loads((ROOT / "src/perimetro/intel/data/eol.json").read_text())
    source = data["fonte"]
    assert source.startswith("endoflife.date@") and len(source.split("@")[1]) == 40
    for key, item in data["produtos"].items():
        lines = [f"---\ntitle: {item['nome']}\n", "releases:"]
        for c in item["ciclos"]:
            value = c["eol"] if isinstance(c["eol"], str) else str(c["eol"]).lower()
            lines += [f'  - releaseCycle: "{c["ciclo"]}"', f"    eol: {value}", ""]
        (tmp_path / f"{key}.md").write_text("\n".join(lines))
    script = ROOT / "deploy/scripts/eol_catalogo.py"
    copy = tmp_path / "repo/deploy/scripts/eol_catalogo.py"
    copy.parent.mkdir(parents=True)
    copy.write_text(script.read_text())
    (tmp_path / "repo/src/perimetro/intel/data").mkdir(parents=True)
    subprocess.run(  # noqa: S603 - interpretador e script do próprio repositório # nosemgrep
        [sys.executable, str(copy), source.split("@")[1], str(tmp_path)], check=True
    )
    regenerated = json.loads((tmp_path / "repo/src/perimetro/intel/data/eol.json").read_text())
    assert regenerated == data
