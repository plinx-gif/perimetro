"""Relatório PDF dos achados, com um escritor de PDF mínimo e próprio.

Porquê um escritor próprio (ADR 0012): os geradores HTML→PDF (WeasyPrint, wkhtmltopdf,
Chromium) interpretam HTML, CSS e URLs, e por isso trazem SSRF, leitura de ficheiros
locais e execução de scripts como classes de risco a controlar. Este módulo não tem
nenhuma dessas capacidades:

* só usa a biblioteca padrão; não abre sockets nem ficheiros durante a geração (as
  fontes são lidas e verificadas por SHA-256 quando o módulo é importado);
* emite texto, retângulos e linhas, com quatro fontes TrueType da família IBM Plex
  embutidas sem alterações (licença OFL; ADR 0022 e 0032). Sem imagens, ficheiros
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
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal

from perimetro.core.sanitize import clean_text
from perimetro.reports import ttf
from perimetro.reports.data import Export, FindingRow

MAX_PDF_ROWS = 2_000

A4_LANDSCAPE = (842, 595)  # em pontos
A4_PORTRAIT = (595, 842)
PAGE_WIDTH, PAGE_HEIGHT = A4_LANDSCAPE
MARGIN = 36
TABLE_SIZE = 7.5
ROW_HEIGHT = 13.0

# F1 texto, F2 ênfase, F3 identificadores (CVE, IP, portas), F4 títulos e números.
FONTS: dict[str, ttf.Font] = {
    "F1": ttf.load("IBMPlexSans-Regular.ttf"),
    "F2": ttf.load("IBMPlexSans-SemiBold.ttf"),
    "F3": ttf.load("IBMPlexMono-Regular.ttf"),
    "F4": ttf.load("IBMPlexSerif-SemiBold.ttf"),
}

# Paleta própria (ADR 0032): grafite quente, papel e uma cor de marca (verde
# petróleo). As cores das prioridades foram validadas para daltonismo e contraste;
# nunca aparecem sozinhas (há sempre o texto P1 a P4 ao lado). Valores fixos: nenhum
# dado do tenant escolhe uma cor.
PALETTE: dict[str, tuple[int, int, int]] = {
    "tinta": (0x1A, 0x1D, 0x21),
    "texto": (0x2E, 0x32, 0x37),
    "meta": (0x5B, 0x61, 0x69),
    "suave": (0x85, 0x8A, 0x92),
    "linha": (0xCF, 0xCB, 0xC4),
    "linha-clara": (0xE6, 0xE2, 0xDC),
    "papel": (0xF5, 0xF3, 0xEF),
    "marca": (0x0E, 0x5A, 0x52),
    "grafite": (0x4A, 0x4F, 0x56),
    "P1": (0xA3, 0x16, 0x1B),
    "P2": (0xC2, 0x7C, 0x0E),
    "P3": (0x25, 0x63, 0xA8),
    "P4": (0x8C, 0x91, 0x99),
}

TIERS = ("P1", "P2", "P3", "P4")
TIER_NAMES = {"P1": "Urgente", "P2": "Alta", "P3": "Média", "P4": "Baixa"}

# Colunas do relatório técnico: (título, fonte, largura em pontos, alinhado à direita).
# A soma cabe na largura útil da A4 horizontal (842 - 2 * 36).
COLUMNS: tuple[tuple[str, str, float, bool], ...] = (
    ("Prioridade", "F2", 62, False),
    ("Pont.", "F3", 34, True),
    ("KEV", "F1", 34, False),
    ("CVE ou regra", "F3", 116, False),
    ("Host", "F1", 158, False),
    ("IP e porta", "F3", 118, False),
    ("Produto e versão", "F1", 132, False),
    ("Estado", "F1", 58, False),
    ("Visto a", "F3", 58, True),
)
_CELL_PAD = 8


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
    """Retângulo preenchido (marcadores de prioridade, barras dos gráficos, fundos)."""

    x: float
    y: float
    width: float
    height: float
    color: str


@dataclass(frozen=True, slots=True)
class Rule:
    """Linha reta (separadores, eixos)."""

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
    """Trunca para ``width`` caracteres, com reticências se cortar."""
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


def fit_width(value: object, font: str, size: float, width: float) -> str:
    """Trunca pela largura real da fonte, com reticências se cortar."""
    text = clean_text(value, 400)
    if text_width(text, font, size) <= width:
        return text
    while text and text_width(text + "…", font, size) > width:
        text = text[:-1]
    return text + "…"


# --- Formatos portugueses ------------------------------------------------------------

_MONTHS = (
    "janeiro",
    "fevereiro",
    "março",
    "abril",
    "maio",
    "junho",
    "julho",
    "agosto",
    "setembro",
    "outubro",
    "novembro",
    "dezembro",
)


def long_date(moment: datetime) -> str:
    """``15 de dezembro de 2026, 10:00 UTC``."""
    t = moment.astimezone(UTC)
    return f"{t.day} de {_MONTHS[t.month - 1]} de {t.year}, {t:%H:%M} UTC"


def short_date(moment: datetime) -> str:
    """``14 dez``."""
    t = moment.astimezone(UTC)
    return f"{t.day} {_MONTHS[t.month - 1][:3]}"


def decimal_pt(value: Decimal | float, places: int = 1) -> str:
    return f"{value:.{places}f}".replace(".", ",")


# --- Composição comum aos dois relatórios --------------------------------------------


class Canvas:
    """Páginas com a mesma identidade: cabeçalho com a marca, bloco de título, secções
    com título serifado e rodapé com paginação. Só posiciona; o texto é sempre
    escapado na serialização."""

    def __init__(
        self, size: tuple[int, int], kind: str, organization: str, margin: float = MARGIN
    ) -> None:
        self.width, self.height = size
        self.margin = margin
        self.kind = kind
        self.organization = fit(organization, 60)
        self.pages: list[list[Item]] = [[]]
        self.top = self.height - margin - 30
        self.bottom = margin + 16
        self.y: float = self.top

    @property
    def inner(self) -> float:
        return self.width - 2 * self.margin

    @property
    def right(self) -> float:
        return self.width - self.margin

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

    def paragraph(  # noqa: PLR0913 - posicionamento explícito
        self,
        text: str,
        *,
        font: str = "F1",
        size: float = 9.5,
        color: str = "texto",
        indent: float = 0,
        width: float | None = None,
        leading: float | None = None,
    ) -> None:
        for line in wrap(text, font, size, (width or self.inner) - indent):
            self.text(line, font=font, size=size, color=color, indent=indent, leading=leading)

    def gap(self, size: float = 8) -> None:
        self.y -= size

    def title(self, title: str, facts: Sequence[tuple[str, str]]) -> None:
        """Título serifado e uma pequena ficha (rótulo à esquerda, valor à direita)."""
        self.gap(6)
        self.text(title, font="F4", size=24, color="tinta", leading=34)
        label_width = max(text_width(label, "F1", 8) for label, _ in facts) + 14
        for label, value in facts:
            self.space(13)
            self.y -= 9
            self.add(Text("F1", 8, self.margin, self.y, label, color="suave"))
            self.add(Text("F1", 9, self.margin + label_width, self.y, value, color="texto"))
            self.y -= 4
        self.gap(14)

    def section(self, title: str) -> None:
        """Traço curto em tinta e título serifado em minúsculas."""
        self.space(70)  # nunca deixa um título sozinho no fim da página
        self.gap(14)
        self.add(Rule(self.margin, self.y, self.margin + 22, self.y, 1.6, "tinta"))
        self.gap(8)
        self.text(title, font="F4", size=13.5, color="tinta", leading=22)
        self.gap(2)

    def tier_marker(self, x: float, baseline: float, tier: str, size: float = 8) -> float:
        """Quadrado com a cor da prioridade e o texto (nunca só a cor). Devolve o x final."""
        square = size * 0.82
        self.add(Rect(x, baseline - 0.4, square, square, tier if tier in TIERS else "P4"))
        label = fit(tier, 4)
        self.add(Text("F2", size, x + square + 4, baseline, label, color="tinta"))
        return x + square + 4 + text_width(label, "F2", size)

    def priority_bar(self, counts: Mapping[str, int], x: float, width: float) -> None:
        """Barra segmentada (uma parte por prioridade) com a legenda por baixo.

        As partes são proporcionais; uma prioridade a zero não desenha nada, mas fica
        na legenda com 0. Entre partes há um intervalo branco de 1,5 pt."""
        total = sum(counts.get(t, 0) for t in TIERS)
        height = 12
        top = self.y
        if total == 0:
            self.add(Rect(x, top - height, width, height, "linha-clara"))
        else:
            parts = [t for t in TIERS if counts.get(t, 0)]
            gap = 1.5
            usable = width - gap * (len(parts) - 1)
            cursor = x
            for tier in parts:
                w = usable * counts[tier] / total
                self.add(Rect(cursor, top - height, w, height, tier))
                cursor += w + gap
        legend_y = top - height - 14
        column = width / len(TIERS)
        for i, tier in enumerate(TIERS):
            cx = x + i * column
            end = self.tier_marker(cx, legend_y, tier, 7.5)
            self.add(Text("F1", 7.5, end + 4, legend_y, TIER_NAMES[tier], color="meta"))
            value = str(counts.get(tier, 0))
            self.add(Text("F4", 11, cx, legend_y - 15, value, color="tinta"))
        self.y = legend_y - 22

    def headline(self, number: int, label: str, sub: str, counts: Mapping[str, int]) -> None:
        """Número principal à esquerda e a distribuição por prioridade à direita."""
        self.space(80)
        top = self.y
        value = str(number)
        self.add(Text("F4", 44, self.margin, top - 40, value, color="tinta"))
        x = self.margin + max(text_width(value, "F4", 44), 26) + 12
        self.add(Text("F2", 10.5, x, top - 22, label, color="tinta"))
        self.add(Text("F1", 8.5, x, top - 36, sub, color="meta"))
        bar_x = self.margin + self.inner * 0.5
        self.y = top - 4
        self.priority_bar(counts, bar_x, self.right - bar_x)
        self.y = min(self.y, top - 56)
        self.gap(6)
        self.add(Rule(self.margin, self.y, self.right, self.y, 0.5, "linha"))
        self.gap(14)

    def _mark(self, items: list[Item], x: float, y: float, size: float) -> None:
        """A marca: um quadrado aberto num canto (o perímetro) e um ponto do lado de
        fora (o que ficou exposto). Só retângulos, como o resto do documento."""
        s, t = size, max(size * 0.14, 1.2)
        items.append(Rect(x, y, t, s, "tinta"))  # esquerda
        items.append(Rect(x, y, s, t, "tinta"))  # base
        items.append(Rect(x + s - t, y, t, s * 0.55, "tinta"))  # direita, metade
        items.append(Rect(x, y + s - t, s * 0.55, t, "tinta"))  # topo, metade
        dot = s * 0.3
        items.append(Rect(x + s - dot * 0.6, y + s - dot * 0.6, dot, dot, "marca"))

    def finish(self, note: str) -> list[list[Item]]:
        total = len(self.pages)
        head = self.height - self.margin + 2
        foot = self.margin - 14
        for number, items in enumerate(self.pages, start=1):
            self._mark(items, self.margin, head - 1, 10)
            items.append(Text("F2", 10, self.margin + 16, head, "Perímetro", color="tinta"))
            label = f"{self.kind}  ·  {self.organization}"
            x = self.right - text_width(label, "F1", 7.5)
            items.append(Text("F1", 7.5, x, head + 1, label, color="meta"))
            rule_y = head - 10
            items.append(Rule(self.margin, rule_y, self.right, rule_y, 0.6, "tinta"))
            items.append(Rule(self.margin, foot + 12, self.right, foot + 12, 0.4, "linha"))
            items.append(Text("F1", 7, self.margin, foot, note, color="suave"))
            page = f"Página {number} de {total}"
            x = self.right - text_width(page, "F1", 7.5)
            items.append(Text("F1", 7.5, x, foot, page, color="meta"))
        return self.pages


CONFIDENTIAL_NOTE = (
    "Confidencial. Indica por onde os sistemas podem ser atacados: partilhe só com quem "
    "os vai corrigir."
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
        decimal_pt(r.score),
        "sim" if r.kev else "",
        ident,
        r.hostname,
        host_port if r.port is None else f"{host_port}/{r.protocol}",
        product,
        r.status.replace("_", " "),
        r.last_seen.astimezone(UTC).strftime("%Y-%m-%d"),
    ]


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


def _table_header(page: Canvas) -> None:
    page.space(ROW_HEIGHT * 2 + 4)
    page.y -= ROW_HEIGHT - 3
    x = page.margin
    for title, _, width, right in COLUMNS:
        tx = x + width - _CELL_PAD - text_width(title, "F2", 7) if right else x
        page.add(Text("F2", 7, tx, page.y, title, color="meta"))
        x += width
    page.y -= 5
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.8, "tinta"))


def _table_row(page: Canvas, row: FindingRow) -> None:
    page.y -= ROW_HEIGHT
    base = page.y + 4
    x = page.margin
    for value, (title, font, width, right) in zip(_cells(row), COLUMNS, strict=True):
        if font == "F2":  # coluna da prioridade: marcador e texto
            page.tier_marker(x, base, value, TABLE_SIZE)
        else:
            text = fit_width(value, font, TABLE_SIZE, width - _CELL_PAD)
            size = TABLE_SIZE - 0.5 if font == "F3" else TABLE_SIZE
            tx = x + width - _CELL_PAD - text_width(text, font, size) if right else x
            bold = "F2" if value == "sim" and title == "KEV" else font
            page.add(Text(bold, size, tx, base, text, color="texto"))
        x += width
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.3, "linha-clara"))


def _layout(export: Export) -> list[list[Item]]:
    page = Canvas(A4_LANDSCAPE, "Relatório técnico", export.organization)
    tiers = Counter(r.tier for r in export.rows)
    open_rows = sum(1 for r in export.rows if r.status in ("aberto", "reaberto"))
    kev = sum(1 for r in export.rows if r.kev)
    page.title(
        "Relatório de exposição externa",
        [
            ("Organização", fit(export.organization, 80)),
            ("Gerado a", long_date(export.generated_at)),
            ("Achados", f"{len(export.rows)} no total, {open_rows} abertos ou reabertos"),
        ],
    )
    page.headline(
        len(export.rows),
        "achados neste relatório",
        f"{kev} com exploração confirmada (lista KEV da CISA)",
        tiers,
    )
    for line in _notes(export):
        page.paragraph(line, size=8.5, color="meta")

    if not export.rows:
        page.gap(6)
        page.text("Sem achados registados.")
        return page.finish(CONFIDENTIAL_NOTE)
    page.section("Achados por prioridade")
    _table_header(page)
    for row in export.rows:
        if page.space(ROW_HEIGHT):
            _table_header(page)
        _table_row(page, row)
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
