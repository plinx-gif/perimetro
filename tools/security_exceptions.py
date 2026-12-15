#!/usr/bin/env python3
"""Valida .security-exceptions.yaml e gera argumentos para as ferramentas do CI.

Uso:
  python3 tools/security_exceptions.py check            # falha se houver exceções inválidas
  python3 tools/security_exceptions.py pip-audit-args   # imprime --ignore-vuln <id> ...
  python3 tools/security_exceptions.py osv-config       # imprime a configuração do OSV-Scanner

Regras: cada exceção tem id, owner, reason e expires; a validade máxima é 90 dias a
partir de hoje; uma exceção expirada falha o CI (volta a bloquear).
"""

from __future__ import annotations

import re
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml

FILE = Path(__file__).resolve().parents[1] / ".security-exceptions.yaml"
MAX_DAYS = 90
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{3,80}$")


def load(path: Path = FILE, today: date | None = None) -> list[dict[str, Any]]:
    today = today or date.today()
    data = yaml.safe_load(path.read_text()) or {}
    items = data.get("exceptions") or []
    if not isinstance(items, list):
        raise SystemExit("exceptions tem de ser uma lista")
    errors: list[str] = []
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"#{i}: entrada inválida")
            continue
        errors.extend(
            f"#{i}: falta {f}" for f in ("id", "owner", "reason", "expires") if not item.get(f)
        )
        if item.get("id") and not _ID_RE.fullmatch(str(item["id"])):
            errors.append(f"#{i}: id inválido")
        expires = item.get("expires")
        if isinstance(expires, date):
            if expires < today:
                errors.append(f"#{i} ({item.get('id')}): expirou em {expires}")
            elif expires > today + timedelta(days=MAX_DAYS):
                errors.append(f"#{i} ({item.get('id')}): validade acima de {MAX_DAYS} dias")
        elif expires is not None:
            errors.append(f"#{i}: expires tem de ser uma data AAAA-MM-DD")
    if errors:
        raise SystemExit("exceções de segurança inválidas:\n" + "\n".join(errors))
    return items


def osv_config(items: list[dict[str, Any]]) -> str:
    """Configuração TOML do OSV-Scanner com as mesmas exceções (e o mesmo prazo)."""
    lines = ["# Gerado por tools/security_exceptions.py a partir de .security-exceptions.yaml"]
    for item in items:
        if not item.get("package"):
            continue
        reason = str(item["reason"]).replace("\\", "\\\\").replace('"', '\\"')
        reason = " ".join(reason.split())
        lines += [
            "",
            "[[IgnoredVulns]]",
            f'id = "{item["id"]}"',
            f"ignoreUntil = {item['expires'].isoformat()}",
            f'reason = "{reason}"',
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else "check"
    items = load()
    if command == "pip-audit-args":
        print(" ".join(f"--ignore-vuln {item['id']}" for item in items if item.get("package")))
    elif command == "osv-config":
        print(osv_config(items), end="")
    elif command != "check":
        raise SystemExit(f"comando desconhecido: {command}")


if __name__ == "__main__":
    main()
