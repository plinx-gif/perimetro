#!/usr/bin/env python3
"""Limiares do OpenSSF Scorecard (modo --local) para o CI.

Uso: scorecard --local . --format json | python3 tools/scorecard_gate.py

O modo local analisa a árvore do repositório sem a API do GitHub. As verificações que
dependem do histórico e das definições do repositório (Branch-Protection, Code-Review,
Maintained, Signed-Releases, CII-Best-Practices) ficam para quando o repositório for
público. Fuzzing não é exigido: o Scorecard só reconhece OSS-Fuzz, ClusterFuzzLite e
Atheris em Python; o projeto usa Hypothesis e Schemathesis (ADR 0024 e 0025).
"""

from __future__ import annotations

import json
import sys
from typing import Any

MINIMUM = {
    "Binary-Artifacts": 10,
    "Dangerous-Workflow": 10,
    "Dependency-Update-Tool": 10,
    "Pinned-Dependencies": 10,
    "SAST": 10,
    "Security-Policy": 10,
    "Token-Permissions": 10,
    "Vulnerabilities": 10,
    # Sem a API, o Scorecard não confirma que a AGPL-3.0 é uma licença OSI: 9 é o máximo.
    "License": 9,
}


def gate(report: dict[str, Any]) -> list[str]:
    scores = {c["name"]: int(c["score"]) for c in report.get("checks", [])}
    errors = []
    for name, minimum in MINIMUM.items():
        score = scores.get(name)
        if score is None:
            errors.append(f"{name}: verificação em falta no relatório")
        elif score < minimum:
            errors.append(f"{name}: {score} (mínimo {minimum})")
    return errors


def main() -> int:
    report = json.load(sys.stdin)
    for check in report.get("checks", []):
        print(f"{check['score']:>3}  {check['name']}: {check['reason']}")
    errors = gate(report)
    for error in errors:
        print(f"FALHA {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
