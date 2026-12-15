"""Verificação dos SBOM gerados por sbom.sh (passo 2.8).

    python -I deploy/release/check_sbom.py DIR_SBOM

Falha se algum SBOM não for CycloneDX válido o suficiente para ser útil, ou se não
coincidir com o que está fixado no repositório:

* imagem app: todas as dependências de requirements/runtime.lock, com a mesma versão;
* imagem worker: httpx e nmap presentes, httpx na versão da imagem oficial fixada, e o
  módulo do nuclei presente;
* painel: as dependências de produção são exatamente as de web/package-lock.json.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ("app", "worker", "egress", "unbound", "postgres", "web")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    problems = []
    if data.get("bomFormat") != "CycloneDX":
        problems.append("bomFormat")
    if data.get("specVersion") not in ("1.5", "1.6"):
        problems.append(f"specVersion {data.get('specVersion')}")
    if not str(data.get("serialNumber", "")).startswith("urn:uuid:"):
        problems.append("serialNumber")
    if not data.get("components"):
        problems.append("sem componentes")
    if not data.get("metadata", {}).get("component"):
        problems.append("sem metadata.component")
    if problems:
        raise SystemExit(f"FALHA {path.name}: {', '.join(problems)}")
    return data


def _components(data: dict[str, Any]) -> list[dict[str, Any]]:
    return list(data["components"])


def check_app(data: dict[str, Any]) -> list[str]:
    found = {
        (_norm(c["name"]), c.get("version"))
        for c in _components(data)
        if str(c.get("purl", "")).startswith("pkg:pypi/")
    }
    lock = (ROOT / "requirements" / "runtime.lock").read_text(encoding="utf-8")
    pinned = re.findall(r"^([A-Za-z0-9_.\-]+)==([^\s\\]+)", lock, flags=re.MULTILINE)
    if not pinned:
        return ["runtime.lock sem dependências"]
    return [f"app: falta {n}=={v}" for n, v in pinned if (_norm(n), v) not in found]


def check_worker(data: dict[str, Any]) -> list[str]:
    dockerfile = (ROOT / "deploy" / "docker" / "worker.Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"FROM projectdiscovery/httpx:(v[0-9.]+)@", dockerfile)
    if match is None:
        return ["worker.Dockerfile sem versão do httpx"]
    names = {(c["name"], c.get("version")) for c in _components(data)}
    errors = []
    if ("github.com/projectdiscovery/httpx", match.group(1)) not in names:
        errors.append(f"worker: httpx {match.group(1)} em falta")
    if not any(n == "github.com/projectdiscovery/nuclei/v3" for n, _ in names):
        errors.append("worker: nuclei em falta")
    if not any(n == "nmap" for n, _ in names):
        errors.append("worker: nmap em falta")
    return errors


def check_panel(data: dict[str, Any]) -> list[str]:
    lock = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    expected = {
        (path.rsplit("node_modules/", 1)[-1], meta["version"])
        for path, meta in lock["packages"].items()
        if path and not meta.get("dev")
    }
    required = {
        (c["name"] if "group" not in c else f"{c['group']}/{c['name']}", c["version"])
        for c in _components(data)
        if c.get("scope") == "required"
    }
    if not expected:
        return ["package-lock.json sem dependências de produção"]
    if required != expected:
        return [f"painel: produção no SBOM {sorted(required)} != lock {sorted(expected)}"]
    return []


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    folder = Path(argv[1])
    errors: list[str] = []
    for name in IMAGES:
        data = _load(folder / f"sbom-imagem-{name}.cdx.json")
        print(f"ok    sbom-imagem-{name}: {len(data['components'])} componentes")
        if name == "app":
            errors += check_app(data)
        if name == "worker":
            errors += check_worker(data)
    panel = _load(folder / "sbom-painel.cdx.json")
    errors += check_panel(panel)
    print(f"ok    sbom-painel: {len(panel['components'])} componentes")
    for error in errors:
        print("FALHA", error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
