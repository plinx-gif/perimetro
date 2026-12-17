"""Leitura mínima de fontes TrueType para o escritor de PDF (ADR 0022).

Só lê o que o PDF precisa para medir texto e descrever a fonte: ``head``, ``hhea``,
``hmtx``, ``post``, ``OS/2`` e a subtabela ``cmap`` (3, 1) no formato 4. A fonte é
embutida tal como veio do projeto original (sem subconjunto nem alterações), por isso
não há nada a reescrever e a licença OFL é cumprida sem versões modificadas.

As fontes são carregadas uma vez, quando o módulo é importado, e cada ficheiro tem de
ter o SHA-256 fixado em ``PINNED``: uma fonte trocada na imagem faz falhar o arranque
em vez de ir parar aos PDF dos clientes. Todas as leituras verificam limites.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from importlib import resources

FIRST_CHAR = 32
LAST_CHAR = 255

# Ficheiro -> (nome PostScript, SHA-256). Origem e commit em fonts/README.md.
PINNED: dict[str, tuple[str, str]] = {
    "IBMPlexSans-Regular.ttf": (
        "IBMPlexSans",
        "b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6",
    ),
    "IBMPlexSans-SemiBold.ttf": (
        "IBMPlexSans-SemiBold",
        "c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d",
    ),
    "IBMPlexSerif-SemiBold.ttf": (
        "IBMPlexSerif-SemiBold",
        "857edeaaff0f3913f4dfaf6bc0e9c89ef73e475429cf63d6a3cb5d1022a213d5",
    ),
    "IBMPlexMono-Regular.ttf": (
        "IBMPlexMono",
        "7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43",
    ),
}


class FontError(ValueError):
    """Ficheiro de fonte inválido, truncado ou diferente do fixado."""


@dataclass(frozen=True, slots=True)
class Font:
    postscript_name: str
    data: bytes
    widths: tuple[int, ...]  # avanço de cada código WinAnsi 32..255, em 1/1000 em
    ascent: int
    descent: int
    cap_height: int
    bbox: tuple[int, int, int, int]
    fixed_pitch: bool

    def width(self, raw: bytes, size: float) -> float:
        """Largura em pontos de texto já codificado em WinAnsi."""
        total = 0
        for code in raw:
            total += self.widths[code - FIRST_CHAR] if code >= FIRST_CHAR else 0
        return total * size / 1000


def _u16(data: bytes, at: int) -> int:
    return int(struct.unpack_from(">H", data, at)[0])


def _i16(data: bytes, at: int) -> int:
    return int(struct.unpack_from(">h", data, at)[0])


def _u32(data: bytes, at: int) -> int:
    return int(struct.unpack_from(">I", data, at)[0])


def _tables(data: bytes) -> dict[bytes, bytes]:
    if data[:4] not in (b"\x00\x01\x00\x00", b"true"):
        raise FontError("não é uma fonte TrueType")
    count = _u16(data, 4)
    out: dict[bytes, bytes] = {}
    for i in range(count):
        record = 12 + 16 * i
        tag = data[record : record + 4]
        offset, length = _u32(data, record + 8), _u32(data, record + 12)
        if offset + length > len(data):
            raise FontError("tabela fora do ficheiro")
        out[tag] = data[offset : offset + length]
    return out


def _cmap_format4(cmap: bytes) -> bytes:
    for i in range(_u16(cmap, 2)):
        record = 4 + 8 * i
        platform, encoding = _u16(cmap, record), _u16(cmap, record + 2)
        offset = _u32(cmap, record + 4)
        if (platform, encoding) == (3, 1) and _u16(cmap, offset) == 4:
            length = _u16(cmap, offset + 2)
            if offset + length > len(cmap):
                raise FontError("cmap truncada")
            return cmap[offset : offset + length]
    raise FontError("sem cmap Unicode (3, 1) no formato 4")


def _glyph(sub: bytes, codepoint: int) -> int:
    """Pesquisa no formato 4 (segmentos ordenados por endCode)."""
    segments = _u16(sub, 6) // 2
    ends, starts = 14, 16 + 2 * segments
    deltas, ranges = starts + 2 * segments, starts + 4 * segments
    for s in range(segments):
        if _u16(sub, ends + 2 * s) < codepoint:
            continue
        start = _u16(sub, starts + 2 * s)
        if start > codepoint:
            return 0
        delta, range_offset = _i16(sub, deltas + 2 * s), _u16(sub, ranges + 2 * s)
        if range_offset == 0:
            return (codepoint + delta) & 0xFFFF
        at = ranges + 2 * s + range_offset + 2 * (codepoint - start)
        glyph = _u16(sub, at)
        return (glyph + delta) & 0xFFFF if glyph else 0
    return 0


def parse(data: bytes, postscript_name: str) -> Font:
    try:
        t = _tables(data)
        head, hhea, hmtx, post = t[b"head"], t[b"hhea"], t[b"hmtx"], t[b"post"]
        units = _u16(head, 18)
        if not 16 <= units <= 16384:
            raise FontError("unitsPerEm inválido")
        metrics = _u16(hhea, 34)
        if metrics == 0 or 4 * metrics > len(hmtx):
            raise FontError("hmtx truncada")
        sub = _cmap_format4(t[b"cmap"])

        def scale(value: int) -> int:
            return round(value * 1000 / units)

        widths = []
        for code in range(FIRST_CHAR, LAST_CHAR + 1):
            try:
                char = bytes([code]).decode("cp1252")
            except UnicodeDecodeError:
                char = "?"
            glyph = min(_glyph(sub, ord(char)), metrics - 1)
            widths.append(scale(_u16(hmtx, 4 * glyph)))
        os2 = t.get(b"OS/2", b"")
        cap = _i16(os2, 88) if len(os2) >= 90 and _u16(os2, 0) >= 2 else _i16(hhea, 4)
        bbox = (
            scale(_i16(head, 36)),
            scale(_i16(head, 38)),
            scale(_i16(head, 40)),
            scale(_i16(head, 42)),
        )
        return Font(
            postscript_name=postscript_name,
            data=data,
            widths=tuple(widths),
            ascent=scale(_i16(hhea, 4)),
            descent=scale(_i16(hhea, 6)),
            cap_height=scale(cap),
            bbox=bbox,
            fixed_pitch=_u32(post, 12) != 0,
        )
    except (struct.error, KeyError, IndexError) as exc:
        raise FontError("fonte TrueType inválida") from exc


def load(filename: str) -> Font:
    name, digest = PINNED[filename]
    data = resources.files("perimetro.reports").joinpath("fonts", filename).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise FontError(f"{filename}: SHA-256 diferente do fixado")
    return parse(data, name)
