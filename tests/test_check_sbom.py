"""Verificação dos SBOM da versão (deploy/release/check_sbom.py), com SBOM sintéticos."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_sbom", ROOT / "deploy/release/check_sbom.py")
assert _spec is not None and _spec.loader is not None
check_sbom = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_sbom)


def _bom(components: list[dict[str, Any]], spec: str = "1.6") -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "metadata": {"component": {"type": "container", "name": "x"}},
        "components": components,
    }


def _app_components() -> list[dict[str, Any]]:
    lock = (ROOT / "requirements/runtime.lock").read_text(encoding="utf-8")
    pinned = re.findall(r"^([A-Za-z0-9_.\-]+)==([^\s\\]+)", lock, flags=re.MULTILINE)
    return [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:pypi/{n}@{v}"} for n, v in pinned
    ]


def _worker_components() -> list[dict[str, Any]]:
    return [
        {"name": "github.com/projectdiscovery/httpx", "version": "v1.13.1"},
        {"name": "github.com/projectdiscovery/nuclei/v3", "version": "UNKNOWN"},
        {"name": "nmap", "version": "7.94"},
    ]


def _panel_components() -> list[dict[str, Any]]:
    lock = json.loads((ROOT / "web/package-lock.json").read_text(encoding="utf-8"))
    out = []
    for path, meta in lock["packages"].items():
        if not path:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        scope = "optional" if meta.get("dev") else "required"
        item: dict[str, Any] = {"name": name, "version": meta["version"], "scope": scope}
        if name.startswith("@"):
            item["group"], item["name"] = name.split("/", 1)
        out.append(item)
    return out


def _write(folder: Path, **overrides: dict[str, Any]) -> None:
    boms = {name: _bom([{"name": "base", "version": "1"}]) for name in check_sbom.IMAGES}
    boms["app"] = _bom(_app_components())
    boms["worker"] = _bom(_worker_components())
    for name, bom in {**boms, **overrides}.items():
        target = "sbom-painel" if name == "painel" else f"sbom-imagem-{name}"
        (folder / f"{target}.cdx.json").write_text(json.dumps(bom), encoding="utf-8")
    if "painel" not in overrides:
        panel = _bom(_panel_components(), spec="1.5")
        (folder / "sbom-painel.cdx.json").write_text(json.dumps(panel), encoding="utf-8")


def test_matching_sboms_pass(tmp_path: Path) -> None:
    _write(tmp_path)
    assert check_sbom.main(["x", str(tmp_path)]) == 0


def test_python_dependency_missing_or_other_version_fails(tmp_path: Path) -> None:
    comps = _app_components()
    comps[0] = {**comps[0], "version": "0.0.0"}
    _write(tmp_path, app=_bom(comps))
    assert check_sbom.main(["x", str(tmp_path)]) == 1
    _write(tmp_path, app=_bom(_app_components()[1:]))
    assert check_sbom.main(["x", str(tmp_path)]) == 1


@pytest.mark.parametrize("drop", [0, 1, 2])
def test_worker_without_a_scanner_fails(tmp_path: Path, drop: int) -> None:
    comps = _worker_components()
    del comps[drop]
    _write(tmp_path, worker=_bom(comps))
    assert check_sbom.main(["x", str(tmp_path)]) == 1


def test_worker_with_other_httpx_version_fails(tmp_path: Path) -> None:
    comps = _worker_components()
    comps[0] = {**comps[0], "version": "v1.10.0"}
    _write(tmp_path, worker=_bom(comps))
    assert check_sbom.main(["x", str(tmp_path)]) == 1


def test_panel_with_extra_or_missing_production_dependency_fails(tmp_path: Path) -> None:
    extra = [*_panel_components(), {"name": "lodash", "version": "4.17.21", "scope": "required"}]
    _write(tmp_path, painel=_bom(extra, spec="1.5"))
    assert check_sbom.main(["x", str(tmp_path)]) == 1
    missing = [c for c in _panel_components() if c["name"] != "react"]
    _write(tmp_path, painel=_bom(missing, spec="1.5"))
    assert check_sbom.main(["x", str(tmp_path)]) == 1


@pytest.mark.parametrize(
    "broken",
    [
        {"bomFormat": "SPDX"},
        {"specVersion": "1.2"},
        {"serialNumber": "123"},
        {"components": []},
        {"metadata": {}},
    ],
)
def test_malformed_sbom_is_refused(tmp_path: Path, broken: dict[str, Any]) -> None:
    _write(tmp_path, egress={**_bom([{"name": "a", "version": "1"}]), **broken})
    with pytest.raises(SystemExit, match="FALHA"):
        check_sbom.main(["x", str(tmp_path)])
