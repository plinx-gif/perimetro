"""A versão é a mesma no pacote Python, no pyproject, no painel e nas notas de versão."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import perimetro

ROOT = Path(__file__).resolve().parents[1]


def test_versions_match_and_have_release_notes() -> None:
    py = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    web = json.loads((ROOT / "web/package.json").read_text(encoding="utf-8"))["version"]
    lock = json.loads((ROOT / "web/package-lock.json").read_text(encoding="utf-8"))
    assert py == web == perimetro.__version__ == lock["version"] == lock["packages"][""]["version"]
    assert (ROOT / "docs/releases" / f"v{py}.md").is_file()
