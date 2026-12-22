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
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial

from perimetro.core.sanitize import clean_text
from perimetro.reports import ttf
from perimetro.reports.compliance import mapping
from perimetro.reports.data import Export, FindingRow
from perimetro.reports.remediation import Remedy, remedy_for

MAX_PDF_ROWS = 2_000

A4_LANDSCAPE = (842, 595)  # em pontos
A4_PORTRAIT = (595, 842)
PAGE_WIDTH, PAGE_HEIGHT = A4_LANDSCAPE
MARGIN = 36
TABLE_SIZE = 7.5
ROW_HEIGHT = 14.5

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
    # Capa: painel escuro, a mesma cor da navegação do painel web (ADR 0051).
    "noite": (0x10, 0x13, 0x17),
    "traco": (0x25, 0x2A, 0x31),
    "noite-texto": (0xB9, 0xBD, 0xC3),
    "sinal": (0x4F, 0xB3, 0xA5),
    "branco": (0xFF, 0xFF, 0xFF),
    "P1": (0xA3, 0x16, 0x1B),
    "P2": (0xC2, 0x7C, 0x0E),
    "P3": (0x25, 0x63, 0xA8),
    "P4": (0x8C, 0x91, 0x99),
}

TIERS = ("P1", "P2", "P3", "P4")
TIER_NAMES = {"P1": "Urgente", "P2": "Alta", "P3": "Média", "P4": "Baixa"}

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


# --- Composição comum aos relatórios -------------------------------------------------


@dataclass(frozen=True, slots=True)
class Column:
    """Coluna de uma tabela. ``kind``: ``texto`` ou ``prioridade`` (marcador de cor)."""

    title: str
    font: str
    width: float
    right: bool = False
    kind: str = "texto"


@dataclass(frozen=True, slots=True)
class Cover:
    """Capa: título, subtítulo e a ficha do documento."""

    title: str
    subtitle: str
    facts: tuple[tuple[str, str], ...]


class Canvas:
    """Páginas com a mesma identidade (ADR 0051): capa com a marca em grande e o índice,
    cabeçalho corrido, secções, tabelas com o cabeçalho repetido e rodapé com
    paginação. Só posiciona; o texto é sempre escapado na serialização."""

    def __init__(
        self, size: tuple[int, int], kind: str, organization: str, margin: float = MARGIN
    ) -> None:
        self.width, self.height = size
        self.margin = margin
        self.kind = kind
        self.organization = fit(organization, 60)
        self.pages: list[list[Item]] = [[]]
        self.contents: list[tuple[str, int]] = []  # (secção, índice da página)
        self.top = self.height - margin - 34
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

    def new_page(self) -> None:
        if self.pages[-1]:
            self.pages.append([])
        self.y = self.top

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
        for line in wrap(text, font, size, width or self.inner - indent):
            self.text(line, font=font, size=size, color=color, indent=indent, leading=leading)

    def keep_together(self, draw: Callable[[], None]) -> None:
        """Desenha um bloco inteiro na mesma página: se a mudança de página o partir ao
        meio, desfaz e volta a desenhá-lo no início da seguinte."""
        pages, items, y = len(self.pages), len(self.pages[-1]), self.y
        draw()
        if len(self.pages) > pages and y < self.top:
            del self.pages[pages:]
            del self.pages[-1][items:]
            self.new_page()
            draw()

    def right_text(  # noqa: PLR0913, PLR0917 - posicionamento explícito
        self, x: float, y: float, text: str, font: str, size: float, color: str
    ) -> None:
        self.add(Text(font, size, x - text_width(text, font, size), y, text, color=color))

    def gap(self, size: float = 8) -> None:
        self.y -= size

    def section(self, title: str, lead: str = "", *, new_page: bool = False) -> None:
        """Secção: filete a toda a largura, título serifado e uma frase de entrada. Fica
        no índice da capa."""
        if new_page:
            self.new_page()
        else:
            self.space(120)  # nunca deixa um título sozinho no fim da página
        if self.y < self.top:
            self.gap(20)
        self.contents.append((title, len(self.pages) - 1))
        self.add(Rule(self.margin, self.y, self.right, self.y, 1.2, "tinta"))
        self.gap(9)
        self.text(title, font="F4", size=17, color="tinta", leading=25)
        if lead:
            self.paragraph(lead, size=9, color="meta", width=min(self.inner, 470))
        self.gap(10)

    def subsection(self, title: str, note: str = "") -> None:
        self.space(60)
        self.y -= 10
        self.add(Text("F2", 10, self.margin, self.y, title, color="tinta"))
        if note:
            x = self.margin + text_width(title, "F2", 10) + 8
            self.add(Text("F1", 8, x, self.y, note, color="meta"))
        self.y -= 7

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
        height = 14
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
            self.add(Text("F4", 13, cx, legend_y - 17, value, color="tinta"))
        self.y = legend_y - 24

    def figures(self, items: Sequence[tuple[str, str, str]], width: float) -> float:
        """Coluna de números na margem: valor serifado, rótulo e nota, com um filete entre
        eles. Devolve o y onde acaba (não move o cursor)."""
        y = self.y
        for i, (value, label, note) in enumerate(items):
            if i:
                self.add(Rule(self.margin, y, self.margin + width, y, 0.5, "linha"))
                y -= 6
            y -= 25
            self.add(Text("F4", 27, self.margin, y, value, color="tinta"))
            y -= 13
            self.add(Text("F2", 8.5, self.margin, y, label, color="tinta"))
            if note:
                y -= 10.5
                self.add(Text("F1", 7.5, self.margin, y, note, color="meta"))
            y -= 11
        return y

    # Tabelas

    def table_header(self, columns: Sequence[Column]) -> None:
        self.space(ROW_HEIGHT * 3)
        self.y -= ROW_HEIGHT - 3
        x = self.margin
        for c in columns:
            tx = x + c.width - _CELL_PAD - text_width(c.title, "F2", 7) if c.right else x
            self.add(Text("F2", 7, tx, self.y, c.title, color="meta"))
            x += c.width
        self.y -= 5
        self.add(Rule(self.margin, self.y, self.right, self.y, 0.8, "tinta"))

    def table_row(
        self, columns: Sequence[Column], cells: Sequence[str], *, rule: bool = True
    ) -> None:
        """Uma linha; se não couber, abre página e repete o cabeçalho."""
        if self.space(ROW_HEIGHT):
            self.table_header(columns)
        self.y -= ROW_HEIGHT
        base = self.y + 4.7
        x = self.margin
        for value, c in zip(cells, columns, strict=True):
            if c.kind == "prioridade":
                if value:
                    self.tier_marker(x, base, value, TABLE_SIZE)
            else:
                size = TABLE_SIZE - 0.5 if c.font == "F3" else TABLE_SIZE
                text = fit_width(value, c.font, size, c.width - _CELL_PAD)
                tx = x + c.width - _CELL_PAD - text_width(text, c.font, size) if c.right else x
                if text:
                    self.add(Text(c.font, size, tx, base, text, color="texto"))
            x += c.width
        if rule:
            self.add(Rule(self.margin, self.y, self.right, self.y, 0.3, "linha-clara"))

    def code(self, text: str, indent: float = 0) -> None:
        """Bloco de configuração: Mono sobre papel, com os espaços do original. As linhas
        compridas partem-se pela largura; o fundo é por linha, para poder mudar de página."""
        size, step = 7.5, 11.0
        x = self.margin + indent
        width = self.inner - indent
        limit = max(int((width - 16) / text_width("0", "F3", size)), 20)
        lines: list[str] = []
        for raw in text.expandtabs(2).split("\n"):
            rest = raw
            while len(rest) > limit:  # parte num espaço, se houver um razoável
                cut = rest.rfind(" ", limit // 2, limit) + 1 or limit
                lines.append(rest[:cut])
                rest = "    " + rest[cut:]
            lines.append(rest)
        for i, line in enumerate(lines):
            self.space(step + (6 if i == 0 else 0))
            self.y -= step
            self.add(Rect(x, self.y - 3, width, step + 0.2, "papel"))
            if line.strip():
                self.add(Text("F3", size, x + 8, self.y, line, preformatted=True, color="tinta"))
        self.gap(8)

    # Marca, capa, cabeçalho e rodapé

    def _mark(  # noqa: PLR0913, PLR0917 - posicionamento explícito
        self, items: list[Item], x: float, y: float, size: float, color: str, dot_color: str
    ) -> None:
        """A marca: um quadrado aberto num canto (o perímetro) e um ponto do lado de
        fora (o que ficou exposto). Só retângulos, como o resto do documento."""
        s, t = size, max(size * 0.14, 1.2)
        items.append(Rect(x, y, t, s, color))  # esquerda
        items.append(Rect(x, y, s, t, color))  # base
        items.append(Rect(x + s - t, y, t, s * 0.55, color))  # direita, metade
        items.append(Rect(x, y + s - t, s * 0.55, t, color))  # topo, metade
        dot = s * 0.3
        items.append(Rect(x + s - dot * 0.6, y + s - dot * 0.6, dot, dot, dot_color))

    def _cover(self, cover: Cover, total: int) -> list[Item]:
        """Painel escuro com a marca em grande, título, ficha e índice."""
        items: list[Item] = []
        m = self.margin
        portrait = self.width < self.height
        base = self.height * 0.44
        panel = self.height - base
        items.append(Rect(0, base, self.width, panel, "noite"))
        # Na vertical a marca fica acima do título; na horizontal, ao lado.
        size, lift = (panel * 0.44, 0.38) if portrait else (panel * 0.62, 0.14)
        x = self.width - m - size * 1.12
        self._mark(items, x, base + panel * lift, size, "traco", "sinal")
        self._mark(items, m, self.height - m - 12, 13, "branco", "sinal")
        items.append(Text("F2", 13, m + 21, self.height - m - 11, "Perímetro", color="branco"))
        size_title = 32 if portrait else 36
        lines = wrap(cover.title, "F4", size_title, self.inner * (0.9 if portrait else 0.55))
        y = base + 52 + (len(lines) - 1) * size_title * 1.12
        for line in lines:
            items.append(Text("F4", size_title, m, y, line, color="branco"))
            y -= size_title * 1.12
        items.append(Text("F1", 11, m, base + 28, cover.subtitle, color="noite-texto"))

        split = m + self.inner * (0.56 if portrait else 0.58)
        y = base - 34
        items.append(Text("F2", 9, m, y, "Documento", color="tinta"))
        label_width = max(text_width(label, "F1", 8.5) for label, _ in cover.facts) + 16
        y -= 22
        for label, value in cover.facts:
            items.append(Text("F1", 8.5, m, y, label, color="meta"))
            for line in wrap(value, "F1", 9.5, split - 24 - m - label_width)[:4]:
                items.append(Text("F1", 9.5, m + label_width, y, line, color="tinta"))
                y -= 13
            y -= 7

        y = base - 34
        items.append(Text("F2", 9, split, y, "Neste relatório", color="tinta"))
        y -= 22
        for title, index in self.contents:
            items.append(Text("F1", 9.5, split, y, title, color="tinta"))
            number = str(index + 2)
            x = self.right - text_width(number, "F1", 9.5)
            items.append(Text("F1", 9.5, x, y, number, color="meta"))
            items.append(Rule(split, y - 6, self.right, y - 6, 0.4, "linha"))
            y -= 20

        note = wrap(CONFIDENTIAL_NOTE, "F1", 7.5, self.inner - 90)
        for i, line in enumerate(note):
            items.append(Text("F1", 7.5, m, m + 6 - i * 10, line, color="meta"))
        page = f"Página 1 de {total}"
        x = self.right - text_width(page, "F1", 7.5)
        items.append(Text("F1", 7.5, x, m + 6, page, color="meta"))
        return items

    def finish(self, cover: Cover) -> list[list[Item]]:
        total = len(self.pages) + 1
        head = self.height - self.margin + 2
        foot = self.margin - 14
        for number, items in enumerate(self.pages, start=2):
            self._mark(items, self.margin, head - 1, 9, "tinta", "marca")
            items.append(Text("F2", 8.5, self.margin + 15, head, self.kind, color="tinta"))
            x = self.right - text_width(self.organization, "F1", 8)
            items.append(Text("F1", 8, x, head, self.organization, color="meta"))
            items.append(Text("F1", 7.5, self.margin, foot, "Confidencial", color="meta"))
            page = f"Página {number} de {total}"
            x = self.right - text_width(page, "F1", 7.5)
            items.append(Text("F1", 7.5, x, foot, page, color="meta"))
        return [self._cover(cover, total), *self.pages]


CONFIDENTIAL_NOTE = (
    "Confidencial. Indica por onde os sistemas podem ser atacados: partilhe só com quem "
    "os vai corrigir."
)


# --- Relatório técnico ----------------------------------------------------------------

_OPEN = ("aberto", "reaberto")
_DAYS = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}
MAX_FIXES = 40
FIX_HOSTS = 8
TOP_HOSTS = 10

# A soma cabe na largura útil da A4 horizontal (842 - 2 * 36).
COLUMNS: tuple[Column, ...] = (
    Column("Prio.", "F2", 40, kind="prioridade"),
    Column("Pont.", "F3", 34, right=True),
    Column("KEV", "F2", 28),
    Column("EPSS", "F3", 40, right=True),
    Column("CVSS", "F3", 34, right=True),
    Column("CVE ou regra", "F3", 126),
    Column("Host", "F1", 122),
    Column("IP e porta", "F3", 104),
    Column("Produto e versão", "F1", 88),
    Column("Estado", "F1", 54),
    Column("Prazo", "F3", 50, right=True),
    Column("Visto a", "F3", 50, right=True),
)

_HOST_COLUMNS: tuple[Column, ...] = (
    Column("Nome", "F3", 190),
    Column("Dono", "F1", 114),
    Column("Pior", "F2", 48, kind="prioridade"),
    *(Column(t, "F1", 42, right=True) for t in TIERS),
    Column("Total", "F2", 50, right=True),
)

_DECISION_COLUMNS: tuple[Column, ...] = (
    Column("Prio.", "F2", 40, kind="prioridade"),
    Column("CVE ou regra", "F3", 140),
    Column("Host", "F1", 150),
    Column("Decisão", "F1", 80),
    Column("Reabre a", "F3", 60),
    Column("Justificação", "F1", 300),
)


def iso_day(moment: datetime | None) -> str:
    return "" if moment is None else moment.astimezone(UTC).strftime("%Y-%m-%d")


def _where(r: FindingRow) -> str:
    if r.port is None:  # achado do domínio (DNS e email)
        return "DNS"
    address = f"[{r.ip}]:{r.port}" if ":" in r.ip else f"{r.ip}:{r.port}"
    return f"{address}/{r.protocol}"


def _cells(r: FindingRow) -> list[str]:
    return [
        r.tier,
        decimal_pt(r.score),
        "sim" if r.kev else "",
        "" if r.epss is None else f"{decimal_pt(r.epss * 100)}%",
        "" if r.cvss is None else decimal_pt(r.cvss),
        r.cve or r.rule or "",
        r.hostname,
        _where(r),
        " ".join(p for p in (r.product, r.version) if p) or r.service,
        r.status.replace("_", " "),
        iso_day(r.due),
        iso_day(r.last_seen),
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


def _summary(page: Canvas, export: Export, open_rows: Sequence[FindingRow]) -> None:
    """Números na margem; à direita a distribuição e os nomes com mais problemas."""
    page.section("Resumo")
    kev = sum(1 for r in open_rows if r.kev)
    late = sum(1 for r in open_rows if r.due is not None and r.due < export.generated_at)
    top = page.y
    end = page.figures(
        [
            (str(len(open_rows)), "em aberto", f"de {len(export.rows)} achados no relatório"),
            (str(late), "fora do prazo", "P1 3 dias, P2 7, P3 30, P4 90"),
            (str(kev), "com exploração confirmada", "em aberto e na lista KEV da CISA"),
        ],
        150,
    )
    main = 194.0
    page.y = top - 4
    page.priority_bar(Counter(r.tier for r in open_rows), page.margin + main, page.inner - main)
    page.gap(6)
    for line in _notes(export):
        page.paragraph(line, size=8.5, color="meta", indent=main)
        page.gap(3)
    page.y = min(page.y, end)

    hosts: dict[str, list[FindingRow]] = {}
    for r in open_rows:
        hosts.setdefault(r.hostname, []).append(r)
    if not hosts:
        return
    page.gap(8)
    page.subsection("Nomes com mais problemas em aberto", f"{len(hosts)} nomes afetados")
    # Os números de prioridade ocupam a largura toda: o nome fica com o que sobra.
    spare = page.inner - sum(c.width for c in _HOST_COLUMNS)
    columns = (replace(_HOST_COLUMNS[0], width=190 + spare), *_HOST_COLUMNS[1:])
    page.table_header(columns)
    ranked = sorted(hosts.items(), key=lambda kv: (min(r.tier for r in kv[1]), -len(kv[1]), kv[0]))
    for name, found in ranked[:TOP_HOSTS]:
        tiers = Counter(r.tier for r in found)
        page.table_row(
            columns,
            [
                name,
                next((r.owner for r in found if r.owner), "sem dono"),
                min(tiers),
                *(str(tiers[t]) if tiers[t] else "" for t in TIERS),
                str(len(found)),
            ],
        )


def _findings(page: Canvas, rows: Sequence[FindingRow]) -> None:
    page.section(
        "Achados por prioridade",
        "Um achado por linha. O prazo conta desde que o problema abriu; sem prazo quando já "
        "está corrigido ou decidido.",
        new_page=True,
    )
    totals = Counter(r.tier for r in rows)
    current = ""
    for row in rows:
        if row.tier != current:
            if current:
                page.gap(14)
            current = row.tier
            n = totals[current]
            note = f"{n} achado{'s' if n != 1 else ''}, prazo de {_DAYS.get(current, 90)} dias"
            page.subsection(TIER_NAMES.get(current, ""), note)
            page.table_header(COLUMNS)
        page.table_row(COLUMNS, _cells(row))


def _fixes(page: Canvas, open_rows: Sequence[FindingRow]) -> None:
    """Uma ficha por problema: onde está, o que se viu, como corrigir e referências."""
    groups: dict[tuple[str | None, str | None], list[FindingRow]] = {}
    for r in open_rows:
        groups.setdefault((r.cve, None if r.cve else r.rule), []).append(r)
    if not groups:
        return
    page.section(
        "Correções",
        "Uma ficha por problema em aberto, pela mesma ordem. Os exemplos usam o primeiro nome "
        "afetado. As variantes para Caddy e Apache estão no painel, em Como corrigir.",
        new_page=True,
    )
    indent = 132.0
    for (cve, rule), found in list(groups.items())[:MAX_FIXES]:
        page.keep_together(partial(_fix_card, page, cve, rule, found, indent))
    if len(groups) > MAX_FIXES:
        page.paragraph(
            f"E mais {len(groups) - MAX_FIXES} problemas, com a correção no painel.",
            size=8.5,
            color="meta",
        )


def _recipes(page: Canvas, fix: Remedy, indent: float) -> None:
    for recipe in fix.receitas:
        if recipe.plataforma == "geral":
            # Passos em texto; depois de uma linha vazia vêm comandos de exemplo.
            steps, _, commands = recipe.texto.partition("\n\n")
            for line in steps.split("\n"):
                page.paragraph(line, size=8.5, indent=indent)
            page.gap(4)
            if commands:
                page.code(commands, indent)
        elif recipe.plataforma in _PRINTED:
            page.space(34)
            label = _PRINTED[recipe.plataforma]
            page.text(label, font="F2", size=8, color="meta", indent=indent)
            page.gap(1)
            page.code(recipe.texto, indent)
    if fix.nota:
        page.paragraph(fix.nota, size=8.5, color="meta", indent=indent)


def _fix_card(
    page: Canvas, cve: str | None, rule: str | None, found: list[FindingRow], indent: float
) -> None:
    first = found[0]
    kev = any(r.kev for r in found)
    fix = remedy_for(rule, cve, kev=kev, host=first.hostname, dominio=first.domain)
    page.space(118)
    page.add(Rule(page.margin, page.y, page.right, page.y, 0.5, "linha"))
    page.gap(14)
    top = page.y
    page.tier_marker(page.margin, top, min(r.tier for r in found), 9)
    n = len(found)
    page.add(Text("F1", 7.5, page.margin, top - 14, f"{n} ocorrência{'s' if n != 1 else ''}"))
    if kev:
        page.add(Text("F2", 7.5, page.margin, top - 25, "Na lista KEV", color="P1"))
    ident = fit_width(cve or rule or "", "F3", 9, page.inner - indent)
    page.add(Text("F3", 9, page.margin + indent, top, ident, color="tinta"))
    page.y = top - 6
    if fix is not None:
        page.paragraph(fix.titulo, font="F2", size=10.5, color="tinta", indent=indent)
    places = [r.hostname if r.port is None else f"{r.hostname}:{r.port}" for r in found]
    unique = list(dict.fromkeys(places))
    more = f" e mais {len(unique) - FIX_HOSTS}" if len(unique) > FIX_HOSTS else ""
    facts = [("Onde", ", ".join(unique[:FIX_HOSTS]) + more)]
    products = dict.fromkeys(" ".join(p for p in (r.product, r.version) if p) for r in found)
    seen = ", ".join([p for p in products if p][:4])
    if seen:
        facts.append(("Observado", seen))
    facts.append(
        (
            "Deteção",
            f"{first.confidence}; visto entre {iso_day(min(r.first_seen for r in found))} e "
            f"{iso_day(max(r.last_seen for r in found))}",
        )
    )
    controls = mapping(cve, rule, kev)
    refs = f"ISO 27001 {controls.iso_text()}; NIS2 {controls.nis2_text()}"
    if cve:
        refs = f"nvd.nist.gov/vuln/detail/{cve}; {refs}"
    facts.append(("Referências", refs))
    for label, value in facts:
        page.space(12)
        page.add(Text("F1", 8, page.margin + indent, page.y - 8, label, color="meta"))
        page.paragraph(value, size=8, indent=indent + 62, leading=11.5)
    page.gap(5)
    if fix is None:
        page.paragraph("Sem receita pronta: siga o aviso do fornecedor.", size=8.5, indent=indent)
    else:
        _recipes(page, fix, indent)
    page.gap(12)


_PRINTED = {"nginx": "nginx", "dns": "Zona DNS"}


def _decisions(page: Canvas, rows: Sequence[FindingRow]) -> None:
    decided = [r for r in rows if r.decision_why]
    if not decided:
        return
    page.section(
        "Riscos aceites e falsos positivos",
        "Decisões em vigor, com a justificação registada por quem decidiu.",
    )
    page.table_header(_DECISION_COLUMNS)
    for r in decided:
        # A justificação nunca é cortada: continua nas linhas seguintes.
        lines = wrap(r.decision_why, "F1", TABLE_SIZE, _DECISION_COLUMNS[-1].width - _CELL_PAD)
        for i, line in enumerate(lines):
            head = (
                [
                    r.tier,
                    r.cve or r.rule or "",
                    r.hostname,
                    r.status.replace("_", " "),
                    iso_day(r.decision_until),
                ]
                if i == 0
                else [""] * 5
            )
            page.table_row(_DECISION_COLUMNS, [*head, line], rule=i == len(lines) - 1)


def _layout(export: Export) -> list[list[Item]]:
    page = Canvas(A4_LANDSCAPE, "Relatório técnico", export.organization)
    open_rows = [r for r in export.rows if r.status in _OPEN]
    _summary(page, export, open_rows)
    if export.rows:
        _findings(page, export.rows)
        _fixes(page, open_rows)
        _decisions(page, export.rows)
    else:
        page.gap(6)
        page.text("Sem achados registados.")
    return page.finish(
        Cover(
            "Relatório técnico de vulnerabilidades",
            "Relatório de exposição externa",
            (
                ("Organização", fit(export.organization, 80)),
                ("Gerado a", long_date(export.generated_at)),
                ("Conteúdo", f"{len(export.rows)} achados, {len(open_rows)} em aberto"),
                ("Destina-se a", "Equipa que vai corrigir"),
            ),
        )
    )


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
