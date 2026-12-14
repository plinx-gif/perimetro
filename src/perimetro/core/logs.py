"""Registo estruturado em JSON (uma linha por evento).

Todos os valores passam por ``clean_text``: sequências ANSI, controlos, quebras de linha
e caracteres bidi são removidos, por isso um banner ou um hostname hostil não consegue
forjar linhas de registo nem esconder texto. Nunca registar tokens, palavras-passe ou
chaves: os campos com nomes sensíveis são substituídos por ``[oculto]``.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from perimetro.core.sanitize import clean_text

# color_message: o uvicorn duplica a mensagem com códigos de cor de terminal.
_STANDARD = frozenset(vars(logging.makeLogRecord({})).keys()) | {
    "message",
    "asctime",
    "color_message",
}
_SENSITIVE = ("token", "password", "secret", "authorization", "key", "cookie")
MAX_FIELDS = 32
MAX_VALUE = 512


def _value(key: str, value: Any) -> Any:
    if any(word in key.lower() for word in _SENSITIVE):
        return "[oculto]"
    if isinstance(value, bool | int | float) or value is None:
        return value
    return clean_text(value, MAX_VALUE)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "nivel": record.levelname,
            "origem": record.name,
            "msg": clean_text(record.getMessage(), MAX_VALUE),
        }
        extras = [(k, v) for k, v in vars(record).items() if k not in _STANDARD]
        for key, value in extras[:MAX_FIELDS]:
            event[clean_text(key, 64)] = _value(key, value)
        if record.exc_info and record.exc_info[0] is not None:
            event["excecao"] = record.exc_info[0].__name__  # sem traceback com dados
        return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


def setup_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
