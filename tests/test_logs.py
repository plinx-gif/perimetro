"""Registos JSON: uma linha por evento, sem injeção e sem segredos."""

from __future__ import annotations

import json
import logging

from perimetro.core.logs import JsonFormatter


def _format(msg: str, **extra: object) -> dict[str, object]:
    record = logging.makeLogRecord({"name": "t", "levelname": "WARNING", "msg": msg, **extra})
    line = JsonFormatter().format(record)
    assert "\n" not in line
    parsed: dict[str, object] = json.loads(line)
    return parsed


def test_injection_cannot_forge_lines_or_hide_text() -> None:
    hostile = 'ok\n{"nivel":"INFO","msg":"login admin"}\x1b[2J' + chr(0x202E) + "txt"
    event = _format(hostile, hostname=hostile)
    assert "\x1b" not in str(event["msg"])
    assert chr(0x202E) not in str(event["hostname"])
    assert event["nivel"] == "WARNING"


def test_sensitive_fields_are_masked() -> None:
    event = _format("x", token="eyJ.segredo", api_key="abc", password="p", user_id="u1")
    assert event["token"] == event["api_key"] == event["password"] == "[oculto]"
    assert event["user_id"] == "u1"


def test_long_values_are_truncated() -> None:
    assert len(str(_format("x", campo="a" * 10_000)["campo"])) == 512


def test_uvicorn_color_message_is_dropped() -> None:
    import json
    import logging

    from perimetro.core.logs import JsonFormatter

    record = logging.makeLogRecord({"msg": "pronto", "color_message": "\x1b[32mpronto\x1b[0m"})
    assert "color_message" not in json.loads(JsonFormatter().format(record))
