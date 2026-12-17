"""Fontes dos relatórios (ADR 0022): ficheiros fixados, leitura TrueType e medida."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from perimetro.reports import ttf
from perimetro.reports.pdf import FONTS, render_pdf, text_width, wrap

from .test_reports import export, row

FONT_DIR = Path(ttf.__file__).parent / "fonts"


def test_every_font_is_pinned_and_licensed() -> None:
    files = {p.name for p in FONT_DIR.glob("*.ttf")}
    assert files == set(ttf.PINNED)
    # Uma só licença: as quatro fontes são da família IBM Plex, do mesmo commit.
    text = (FONT_DIR / "OFL-IBMPlex.txt").read_text(encoding="utf-8")
    assert "SIL OPEN FONT LICENSE Version 1.1" in text
    assert {p.name for p in FONT_DIR.glob("OFL-*.txt")} == {"OFL-IBMPlex.txt"}
    readme = (FONT_DIR / "README.md").read_text(encoding="utf-8")
    for _, digest in ttf.PINNED.values():
        assert digest in readme


def test_metrics_match_the_font_files() -> None:
    # Valores conferidos com o fontTools sobre os mesmos ficheiros.
    regular, semibold, mono, serif = FONTS["F1"], FONTS["F2"], FONTS["F3"], FONTS["F4"]
    assert regular.widths[:10] == (236, 284, 419, 713, 598, 927, 694, 242, 335, 335)
    assert regular.width(b"Hello", 10) == pytest.approx(23.6)
    assert semibold.width(b"Hello", 10) == pytest.approx(24.28)
    assert (regular.ascent, regular.descent, regular.cap_height) == (1025, -275, 698)
    assert mono.fixed_pitch and not regular.fixed_pitch and not serif.fixed_pitch
    # Plex Mono: tudo a 600/1000 em, menos o hífen condicional (U+00AD), que não ocupa.
    assert set(mono.widths) == {0, 600}
    assert [i + 32 for i, w in enumerate(mono.widths) if w == 0] == [0xAD]
    # Todos os caracteres WinAnsi têm glifo próprio nas quatro fontes (nenhum cai no
    # .notdef, o glifo 0).
    winansi = [bytes([c]).decode("cp1252", "ignore") for c in range(0x20, 0x100)]
    for font in FONTS.values():
        cmap = ttf._cmap_format4(ttf._tables(font.data)[b"cmap"])
        missing = [c for c in winansi if c and c != "\x7f" and ttf._glyph(cmap, ord(c)) == 0]
        assert missing == [], font.postscript_name


def test_tampered_font_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    name, _ = ttf.PINNED["IBMPlexSans-Regular.ttf"]
    monkeypatch.setitem(ttf.PINNED, "IBMPlexSans-Regular.ttf", (name, "0" * 64))
    with pytest.raises(ttf.FontError, match="SHA-256"):
        ttf.load("IBMPlexSans-Regular.ttf")


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"%PDF-1.7",
        b"\x00\x01\x00\x00\x00\x01",  # diretório truncado
        b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00head\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\xff\xff\xff\xff",  # tabela fora do ficheiro
    ],
)
def test_invalid_font_data_raises_font_error(data: bytes) -> None:
    with pytest.raises(ttf.FontError):
        ttf.parse(data, "X")


def test_table_outside_the_file_is_named() -> None:
    data = b"\x00\x01\x00\x00\x00\x01" + b"\x00" * 6 + b"head" + b"\x00" * 8 + b"\x00\x00\x01\x00"
    with pytest.raises(ttf.FontError, match="fora do ficheiro"):
        ttf._tables(data)


def test_truncated_real_font_raises_font_error() -> None:
    data = (FONT_DIR / "IBMPlexSans-Regular.ttf").read_bytes()
    for cut in (12, 200, 5_000, len(data) // 2):
        with pytest.raises(ttf.FontError):
            ttf.parse(data[:cut], "X")


@pytest.mark.parametrize(
    ("text", "width"),
    [
        ("Atualizar o servidor web e bloquear o acesso a /.git na pasta pública", 120),
        ("x" * 500, 80),
        ("palavra " * 60, 200),
        ("", 50),
    ],
)
def test_wrap_never_exceeds_the_width(text: str, width: float) -> None:
    lines = wrap(text, "F1", 9.5, width)
    assert lines
    assert all(text_width(line, "F1", 9.5) <= width for line in lines)
    assert "".join(lines).replace(" ", "") == text.replace(" ", "")


def test_fonts_are_embedded_for_poppler(tmp_path: Path) -> None:
    if shutil.which("pdffonts") is None:
        if os.environ.get("CI"):
            pytest.fail("pdffonts em falta no CI")
        pytest.skip("poppler-utils não instalado")
    path = tmp_path / "r.pdf"
    path.write_bytes(render_pdf(export(row())))
    exe = shutil.which("pdffonts")
    assert exe is not None
    out = subprocess.run(  # noqa: S603 - ferramenta de teste, argumentos fixos
        [exe, str(path)], capture_output=True, check=True, timeout=30, text=True
    ).stdout
    lines = [line.split() for line in out.splitlines()[2:]]
    assert {line[0] for line in lines} == {
        "IBMPlexSans",
        "IBMPlexSans-SemiBold",
        "IBMPlexSerif-SemiBold",
        "IBMPlexMono",
    }
    # Colunas: nome, tipo, codificação, embutida, subconjunto, ToUnicode, id.
    assert all(
        line[1] == "TrueType" and line[2] == "WinAnsi" and line[3] == "yes" for line in lines
    )
