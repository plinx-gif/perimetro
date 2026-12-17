"""Relatório PDF dos achados, com um escritor de PDF mínimo e próprio.

Porquê um escritor próprio (ADR 0012): os geradores HTML→PDF (WeasyPrint, wkhtmltopdf,
Chromium) interpretam HTML, CSS e URLs, e por isso trazem SSRF, leitura de ficheiros
locais e execução de scripts como classes de risco a controlar. Este módulo não tem
nenhuma dessas capacidades:

* só usa a biblioteca padrão; não abre sockets nem ficheiros durante a geração (as
  fontes são lidas e verificadas por SHA-256 quando o módulo é importado);
* emite texto, retângulos e linhas, com três fontes TrueType embutidas sem alterações
  (IBM Plex Sans e JetBrains Mono, licença OFL; ADR 0022). Sem imagens, ficheiros
  anexos, ações, anotações, ligações, JavaScript, formulários nem metadados XMP;
* cada valor passa por ``clean_text`` (remove controlos, ANSI e bidi), é convertido
  para WinAnsi (o que não existe vira ``?``) e tem ``\\``, ``(`` e ``)`` escapados,
  por isso nenhum dado consegue fechar a string e injetar operadores PDF;
* coordenadas, tamanhos e cores são números formatados por ``_num`` e cores de uma
  paleta fixa: nenhum dado do tenant chega a um operando que não seja uma string.
"""

from __future__ import annotations

import zlib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC

from perimetro.core.sanitize import clean_text
from perimetro.reports import ttf
from perimetro.reports.data import Export, FindingRow

MAX_PDF_ROWS = 2_000

A4_LANDSCAPE = (842, 595)  # em pontos
A4_PORTRAIT = (595, 842)
PAGE_WIDTH, PAGE_HEIGHT = A4_LANDSCAPE
MARGIN = 36
TABLE_SIZE = 7.5
ROW_HEIGHT = 11.0
# JetBrains Mono é monoespaçada (600/1000 em): permite truncar cada célula ao carácter
# exato. tests/test_reports.py confirma o valor na própria fonte.
_MONO_ADVANCE = 0.6

# F1 texto, F2 títulos e ênfase, F3 tabelas, identificadores e etiquetas.
FONTS: dict[str, ttf.Font] = {
    "F1": ttf.load("IBMPlexSans-Regular.ttf"),
    "F2": ttf.load("IBMPlexSans-SemiBold.ttf"),
    "F3": ttf.load("JetBrainsMono-Regular.ttf"),
}

# Paleta sóbria (tons de ardósia) e uma cor por prioridade. Valores fixos: nenhum dado
# do tenant escolhe uma cor.
PALETTE: dict[str, tuple[int, int, int]] = {
    "tinta": (0x0F, 0x17, 0x2A),
    "texto": (0x1E, 0x29, 0x3B),
    "titulo": (0x33, 0x41, 0x55),
    "meta": (0x47, 0x55, 0x69),
    "suave": (0x64, 0x74, 0x8B),
    "linha": (0xCB, 0xD5, 0xE1),
    "linha-clara": (0xE2, 0xE8, 0xF0),
    "fundo": (0xF1, 0xF5, 0xF9),
    "P1": (0x99, 0x1B, 0x1B),
    "P2": (0xB4, 0x53, 0x09),
    "P3": (0x1D, 0x4E, 0xD8),
    "P4": (0x64, 0x74, 0x8B),
}

# (título, largura em caracteres)
COLUMNS: tuple[tuple[str, int], ...] = (
    ("Prio", 4),
    ("Pont.", 5),
    ("KEV", 3),
    ("CVE / regra", 18),
    ("Host", 38),
    ("IP:porta", 24),
    ("Produto e versão", 38),
    ("Estado", 14),
    ("Última", 10),
)
_GAP = 2


@dataclass(frozen=True, slots=True)
class Text:
    font: str
    size: float
    x: float
    y: float
    text: str
    preformatted: bool = False
    color: str = "tinta"


@dataclass(frozen=True, slots=True)
class Rect:
    """Retângulo preenchido (barras de prioridade, fundos de cabeçalho)."""

    x: float
    y: float
    width: float
    height: float
    color: str


@dataclass(frozen=True, slots=True)
class Rule:
    """Linha reta (separadores)."""

    x1: float
    y1: float
    x2: float
    y2: float
    width: float
    color: str


Item = Text | Rect | Rule


# --- Texto seguro ------------------------------------------------------------------


_UNSAFE = frozenset(range(0x20)) | frozenset(range(0x7F, 0xA0))


def to_winansi(value: object, max_length: int = 512, *, collapse: bool = True) -> bytes:
    """Texto em WinAnsi (cp1252); o que não é representável fica ``?``.

    Com ``collapse`` o texto passa por ``clean_text`` (que também junta espaços). Sem
    ele (linhas da tabela, já compostas a partir de células limpas) os espaços de
    alinhamento ficam, mas qualquer controlo continua a ser trocado por espaço: a
    garantia de não haver CR, LF ou outros controlos está aqui, na serialização.
    """
    text = clean_text(value, max_length) if collapse else str(value)[:max_length]
    out = bytearray()
    for char in text:
        if ord(char) in _UNSAFE:
            out += b" "
            continue
        try:
            out += char.encode("cp1252")
        except UnicodeEncodeError:
            out += b"?"
    return bytes(out)


def pdf_string(value: object, max_length: int = 512, *, collapse: bool = True) -> bytes:
    """String literal PDF. Só ``\\``, ``(`` e ``)`` têm significado dentro de ``(...)``;
    os controlos (incluindo CR e LF) são removidos antes."""
    raw = to_winansi(value, max_length, collapse=collapse)
    escaped = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return b"(" + escaped + b")"


def fit(value: object, width: int) -> str:
    """Trunca para ``width`` caracteres (Courier), com reticências se cortar."""
    text = clean_text(value, max(width * 4, 64))
    if len(text) <= width:
        return text
    return text[: width - 1] + "…"


# --- Medida e quebra de linha -------------------------------------------------------


def text_width(text: str, font: str, size: float) -> float:
    return FONTS[font].width(to_winansi(text, 4096), size)


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    """Quebra por palavras pela largura real da fonte; palavras maiores do que a linha
    são cortadas ao carácter."""
    lines: list[str] = []
    current = ""
    for original in clean_text(text, 4000).split(" "):
        word = original
        while text_width(word, font, size) > width and len(word) > 1:
            cut = len(word)
            while cut > 1 and text_width(word[:cut], font, size) > width:
                cut -= 1
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:cut])
            word = word[cut:]
        candidate = f"{current} {word}" if current else word
        if current and text_width(candidate, font, size) > width:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current or not lines:
        lines.append(current)
    return lines


# --- Composição comum aos dois relatórios --------------------------------------------


class Canvas:
    """Páginas com a mesma identidade: faixa de cabeçalho, título, indicadores, secções
    numeradas e rodapé com paginação. Só posiciona; o texto é sempre escapado na
    serialização."""

    def __init__(self, size: tuple[int, int], label: str, margin: float = MARGIN) -> None:
        self.width, self.height = size
        self.margin = margin
        self.label = label
        self.pages: list[list[Item]] = [[]]
        self.top = self.height - margin - 16
        self.bottom = margin + 20
        self.y: float = self.top

    @property
    def inner(self) -> float:
        return self.width - 2 * self.margin

    def add(self, item: Item) -> None:
        self.pages[-1].append(item)

    def space(self, needed: float) -> bool:
        """Garante ``needed`` pontos na página; devolve True se abriu outra."""
        if self.y - needed >= self.bottom:
            return False
        self.pages.append([])
        self.y = self.top
        return True

    def text(  # noqa: PLR0913 - posicionamento explícito
        self,
        text: str,
        *,
        font: str = "F1",
        size: float = 9.5,
        color: str = "texto",
        indent: float = 0,
        leading: float | None = None,
    ) -> None:
        step = leading or size * 1.45
        self.space(step)
        self.y -= size
        self.add(Text(font, size, self.margin + indent, self.y, text, color=color))
        self.y -= step - size

    def paragraph(
        self,
        text: str,
        *,
        font: str = "F1",
        size: float = 9.5,
        color: str = "texto",
        indent: float = 0,
    ) -> None:
        for line in wrap(text, font, size, self.inner - indent):
            self.text(line, font=font, size=size, color=color, indent=indent)

    def gap(self, size: float = 8) -> None:
        self.y -= size

    def title(self, title: str, meta: str) -> None:
        self.text(title, font="F2", size=18, color="tinta", leading=24)
        self.text(meta, font="F3", size=8, color="meta", leading=12)
        self.gap(4)
        self.add(Rule(self.margin, self.y, self.width - self.margin, self.y, 1.5, "tinta"))
        self.gap(16)

    def kpis(self, cells: Sequence[tuple[str, str, str]]) -> None:
        """Linha de indicadores: (etiqueta, valor, cor do valor)."""
        height = 44
        self.space(height + 16)
        top, bottom = self.y, self.y - height
        left, right = self.margin, self.width - self.margin
        self.add(Rule(left, top, right, top, 0.6, "linha"))
        self.add(Rule(left, bottom, right, bottom, 0.6, "linha"))
        cell = self.inner / len(cells)
        for i, (label, value, color) in enumerate(cells):
            x = left + i * cell
            if i:
                self.add(Rule(x, top - 6, x, bottom + 6, 0.5, "linha-clara"))
            self.add(Text("F1", 7, x + 10, top - 14, label.upper(), color="suave"))
            self.add(Text("F3", 16, x + 10, bottom + 10, value, color=color))
        self.y = bottom - 18

    def section(self, number: int, title: str) -> None:
        self.space(52)  # nunca deixa um título sozinho no fim da página
        self.gap(10)
        self.text(f"{number:02d}. {title.upper()}", font="F2", size=10.5, color="titulo")
        self.gap(1)
        self.add(Rule(self.margin, self.y, self.width - self.margin, self.y, 0.6, "linha-clara"))
        self.gap(10)

    def finish(self, note: str) -> list[list[Item]]:
        total = len(self.pages)
        head = self.height - self.margin + 6
        foot = self.margin - 10
        for number, items in enumerate(self.pages, start=1):
            label = f"PERÍMETRO // {self.label}"
            items.append(Text("F3", 7, self.margin, head, label, color="suave"))
            confidential = "CONFIDENCIAL"
            x = self.width - self.margin - text_width(confidential, "F3", 7)
            items.append(Text("F3", 7, x, head, confidential, color="P1"))
            items.append(Text("F1", 7, self.margin, foot, note, color="suave"))
            page = f"Página {number} de {total}"
            x = self.width - self.margin - text_width(page, "F1", 7.5)
            items.append(Text("F1", 7.5, x, foot, page, color="suave"))
        return self.pages


CONFIDENTIAL_NOTE = (
    "Descreve a exposição de sistemas a ataques. Partilhe só com quem precisa de agir."
)


# --- Relatório técnico ----------------------------------------------------------------


def _cells(r: FindingRow) -> list[str]:
    ident = r.cve or r.rule or ""
    if r.port is None:  # achado do domínio (DNS e email)
        host_port = "DNS"
    else:
        host_port = f"[{r.ip}]:{r.port}" if ":" in r.ip else f"{r.ip}:{r.port}"
    product = " ".join(p for p in (r.product, r.version) if p) or r.service
    return [
        r.tier,
        f"{r.score:.1f}",
        "sim" if r.kev else "",
        ident,
        r.hostname,
        host_port if r.port is None else f"{host_port}/{r.protocol}",
        product,
        r.status.replace("_", " "),
        r.last_seen.astimezone(UTC).strftime("%Y-%m-%d"),
    ]


def _row_text(values: Sequence[str]) -> str:
    parts = [fit(v, w).ljust(w) for v, (_, w) in zip(values, COLUMNS, strict=True)]
    return (" " * _GAP).join(parts).rstrip()


def _notes(export: Export) -> list[str]:
    lines = [
        "Ordem: prioridade (P1 é a mais urgente) e pontuação. A prioridade segue a lista "
        "KEV, depois a probabilidade de exploração (EPSS), depois a gravidade (CVSS).",
        "Só constam serviços de ativos com autorização verificada. As provas não são "
        "incluídas neste relatório.",
    ]
    if export.truncated:
        lines.append(
            f"Atenção: o relatório inclui só os primeiros {len(export.rows)} achados. "
            "Use a exportação CSV para a lista completa."
        )
    return lines


def _layout(export: Export) -> list[list[Item]]:
    page = Canvas(A4_LANDSCAPE, "RELATÓRIO DE EXPOSIÇÃO EXTERNA")
    generated = export.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    page.title(
        "Relatório de exposição externa",
        f"Organização: {fit(export.organization, 80)}  |  Gerado em {generated}  |  "
        f"{len(export.rows)} achados",
    )
    tiers = Counter(r.tier for r in export.rows)
    open_rows = sum(1 for r in export.rows if r.status in ("aberto", "reaberto"))
    kev = sum(1 for r in export.rows if r.kev)
    page.kpis(
        [
            ("Prioridade P1", str(tiers.get("P1", 0)), "P1" if tiers.get("P1") else "tinta"),
            ("Prioridade P2", str(tiers.get("P2", 0)), "P2" if tiers.get("P2") else "tinta"),
            ("P3 e P4", str(tiers.get("P3", 0) + tiers.get("P4", 0)), "tinta"),
            ("Na lista KEV da CISA", str(kev), "P1" if kev else "tinta"),
            ("Abertos ou reabertos", str(open_rows), "tinta"),
        ]
    )
    for line in _notes(export):
        page.paragraph(line, size=8.5, color="meta")
    page.gap(6)

    left = page.margin
    width = page.inner
    header = _row_text([title for title, _ in COLUMNS])

    def table_header() -> None:
        page.space(ROW_HEIGHT * 2)
        page.add(Rect(left - 4, page.y - ROW_HEIGHT - 1, width + 8, ROW_HEIGHT + 2, "fundo"))
        page.y -= ROW_HEIGHT - 2.5
        page.add(Text("F3", TABLE_SIZE, left, page.y, header, True, "titulo"))
        page.y -= 4.5

    if not export.rows:
        page.text("Sem achados registados.")
    else:
        page.section(1, "Achados por prioridade")
        table_header()
    for row in export.rows:
        if page.space(ROW_HEIGHT):
            table_header()
        page.y -= ROW_HEIGHT
        base = page.y + 2.5
        page.add(Rect(left - 4, page.y, 2, ROW_HEIGHT - 2, row.tier))
        page.add(Text("F3", TABLE_SIZE, left, base, _row_text(_cells(row)), True, "tinta"))
        page.add(Rule(left - 4, page.y - 1, left + width + 4, page.y - 1, 0.3, "linha-clara"))
    return page.finish(CONFIDENTIAL_NOTE)


# --- Serialização -------------------------------------------------------------------


def _color(name: str) -> bytes:
    r, g, b = PALETTE[name]
    return b"%s %s %s" % (_num(r / 255), _num(g / 255), _num(b / 255))


def _content_stream(items: Iterable[Item]) -> bytes:
    ops = []
    for t in items:
        if isinstance(t, Text):
            if t.font not in FONTS:
                raise ValueError("fonte desconhecida")
            text = pdf_string(t.text, 1024, collapse=not t.preformatted)
            ops.append(
                b"BT /%s %s Tf %s rg %s %s Td %s Tj ET"
                % (t.font.encode(), _num(t.size), _color(t.color), _num(t.x), _num(t.y), text)
            )
        elif isinstance(t, Rect):
            ops.append(
                b"%s rg %s %s %s %s re f"
                % (_color(t.color), _num(t.x), _num(t.y), _num(t.width), _num(t.height))
            )
        else:
            ops.append(
                b"%s RG %s w %s %s m %s %s l S"
                % (_color(t.color), _num(t.width), _num(t.x1), _num(t.y1), _num(t.x2), _num(t.y2))
            )
    return b"\n".join(ops) + b"\n"


def _num(value: float) -> bytes:
    text = f"{float(value):.3f}".rstrip("0").rstrip(".")
    return (text if text not in ("", "-0") else "0").encode("ascii")


def _utf16_hex(text: str) -> bytes:
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def _stream(data: bytes, extra: bytes = b"") -> bytes:
    packed = zlib.compress(data, 9)
    return b"<< /Length %d /Filter /FlateDecode%s >>\nstream\n%s\nendstream" % (
        len(packed),
        extra,
        packed,
    )


def write_pdf(
    pages: Sequence[Sequence[Item]], title: str, size: tuple[int, int] = A4_LANDSCAPE
) -> bytes:
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog = add(b"")  # preenchido no fim
    pages_id = add(b"")
    used = sorted({i.font for items in pages for i in items if isinstance(i, Text)})
    font_ids = {}
    for name in used:
        font = FONTS[name]
        data = add(_stream(font.data, b" /Length1 %d" % len(font.data)))
        flags = 32 | (1 if font.fixed_pitch else 0)  # não simbólica; monoespaçada
        descriptor = add(
            b"<< /Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [%s] "
            b"/ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 "
            b"/FontFile2 %d 0 R >>"
            % (
                font.postscript_name.encode(),
                flags,
                b" ".join(b"%d" % v for v in font.bbox),
                font.ascent,
                font.descent,
                font.cap_height,
                data,
            )
        )
        font_ids[name] = add(
            b"<< /Type /Font /Subtype /TrueType /BaseFont /%s /FirstChar %d /LastChar %d "
            b"/Widths [%s] /Encoding /WinAnsiEncoding /FontDescriptor %d 0 R >>"
            % (
                font.postscript_name.encode(),
                ttf.FIRST_CHAR,
                ttf.LAST_CHAR,
                b" ".join(b"%d" % w for w in font.widths),
                descriptor,
            )
        )
    fonts = b" ".join(b"/%s %d 0 R" % (n.encode(), i) for n, i in font_ids.items())
    kids = []
    for items in pages:
        content = add(_stream(_content_stream(items)))
        kids.append(
            add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] "
                b"/Resources << /Font << %s >> >> /Contents %d 0 R >>"
                % (pages_id, size[0], size[1], fonts, content)
            )
        )
    info = add(b"<< /Title %s /Producer %s >>" % (_utf16_hex(title), _utf16_hex("Perímetro")))
    objects[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id
    objects[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
        b" ".join(b"%d 0 R" % k for k in kids),
        len(kids),
    )

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        catalog,
        info,
        xref,
    )
    return bytes(out)


def render_pdf(export: Export) -> bytes:
    return write_pdf(_layout(export), "Perímetro: relatório de exposição externa")
