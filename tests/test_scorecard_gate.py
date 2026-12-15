"""Limiares do Scorecard: falham com notas baixas ou verificações em falta."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import scorecard_gate as sg


def _report(**overrides: int) -> dict[str, object]:
    scores = {**sg.MINIMUM, **overrides}
    return {"checks": [{"name": n, "score": s, "reason": "r"} for n, s in scores.items()]}


def test_all_at_minimum_passes() -> None:
    assert sg.gate(_report()) == []


def test_low_score_fails() -> None:
    assert sg.gate(_report(**{"Token-Permissions": 9})) == ["Token-Permissions: 9 (mínimo 10)"]


def test_inconclusive_or_missing_check_fails() -> None:
    report = _report(**{"Pinned-Dependencies": -1})
    assert sg.gate(report) == ["Pinned-Dependencies: -1 (mínimo 10)"]
    report["checks"] = [c for c in report["checks"] if c["name"] != "SAST"]  # type: ignore[index, union-attr]
    assert "SAST: verificação em falta no relatório" in sg.gate(report)
