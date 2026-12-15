"""O registo de exceções de segurança é válido e as exceções expiram."""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import security_exceptions as se

TODAY = date(2026, 12, 14)
ROW = "exceptions:\n  - {id: CVE-2026-1234, package: x, owner: a, reason: r, expires: %s}\n"


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "ex.yaml"
    path.write_text(body)
    return path


def test_repository_file_is_valid() -> None:
    se.load()


def test_expired_exception_blocks(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="expirou"):
        se.load(_write(tmp_path, ROW % "2026-01-01"), today=TODAY)


def test_exception_longer_than_90_days_blocks(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="90 dias"):
        se.load(_write(tmp_path, ROW % "2027-12-01"), today=TODAY)


def test_missing_fields_block(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="falta owner"):
        se.load(_write(tmp_path, "exceptions:\n  - {id: CVE-2026-1234}\n"), today=TODAY)


def test_valid_exception(tmp_path: Path) -> None:
    assert se.load(_write(tmp_path, ROW % "2027-01-31"), today=TODAY)[0]["id"] == "CVE-2026-1234"


def test_osv_config_uses_the_same_exceptions_and_deadline(tmp_path: Path) -> None:
    import tomllib

    body = (
        "exceptions:\n"
        '  - {id: GHSA-aaaa-bbbb-cccc, package: x, owner: a, reason: "diz \\"não\\"\\n'
        '  alcançável", expires: 2027-01-31}\n'
        "  - {id: semgrep.rule, owner: a, reason: r, expires: 2027-01-31}\n"
    )
    items = se.load(_write(tmp_path, body), today=TODAY)
    config = tomllib.loads(se.osv_config(items))
    assert config["IgnoredVulns"] == [
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "ignoreUntil": date(2027, 1, 31),
            "reason": 'diz "não" alcançável',
        }
    ]
    assert tomllib.loads(se.osv_config([])) == {}
