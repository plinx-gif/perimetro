"""Tratamento de texto não confiável vindo de alvos (banners, títulos, cabeçalhos).

Tudo o que um scanner devolve é controlado por quem gere o alvo. Antes de guardar:
remove sequências ANSI e caracteres de controlo (C0, C1, bidi), normaliza para NFC e
trunca. A codificação de HTML fica para a camada de apresentação (React escapa por
omissão); aqui não se tenta "limpar HTML", que é um modelo de defesa frágil.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

MAX_FIELD_LENGTH = 1024
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
# Controlos C0/C1 e marcas bidi usadas em ataques "Trojan Source".
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean_text(value: object, max_length: int = MAX_FIELD_LENGTH) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = text[: max_length * 4]  # limita o custo das regex em entradas enormes
    text = _ANSI_RE.sub("", text)
    text = unicodedata.normalize("NFC", text)
    text = _CONTROL_RE.sub(" ", text)
    text = " ".join(text.split())
    return text[:max_length]


# Inclui as variantes de largura total (U+FF1D, U+FF0B, U+FF0D, U+FF20).
_FORMULA_PREFIXES = (
    "=",
    "+",
    "-",
    "@",
    "\t",
    "\r",
    *(chr(c) for c in (0xFF1D, 0xFF0B, 0xFF0D, 0xFF20)),
)


def csv_safe(value: object) -> str:
    """Neutraliza injeção de fórmulas em folhas de cálculo (OWASP CSV Injection)."""
    text = clean_text(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


MAX_URL_LENGTH = 2048


def safe_url(value: object) -> str | None:
    """Devolve um URL seguro para mostrar como ligação, ou None.

    Só ``http``/``https``, sem credenciais embutidas e sem caracteres de controlo. Recusa
    ``javascript:``, ``data:``, ``vbscript:``, URLs relativos e protocolo implícito
    (``//host``). O frontend volta a aplicar a mesma regra antes de criar um ``href``.
    """
    if not isinstance(value, str) or len(value) > MAX_URL_LENGTH:
        return None
    if _CONTROL_RE.search(value) or value != value.strip():
        return None
    try:
        parts = urlsplit(value)
        port = parts.port  # levanta ValueError se for inválida
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return None
    netloc = parts.hostname if port is None else f"{parts.hostname}:{port}"
    if ":" in parts.hostname:
        netloc = f"[{parts.hostname}]" + ("" if port is None else f":{port}")
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))
