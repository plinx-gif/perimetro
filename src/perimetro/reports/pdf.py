"""Relatório PDF dos achados, com um escritor de PDF mínimo que só produz texto.

Porquê um escritor próprio (ADR 0012): os geradores HTML→PDF (WeasyPrint, wkhtmltopdf,
Chromium) interpretam HTML, CSS e URLs, e por isso trazem SSRF, leitura de ficheiros
locais e execução de scripts como classes de risco a controlar. Este módulo não tem
nenhuma dessas capacidades:

* só usa a biblioteca padrão (``zlib`` para comprimir); não abre sockets nem ficheiros;
* só emite texto com as 4 fontes base do PDF (sem fontes, imagens ou ficheiros embutidos);
* não emite ações, anotações, ligações, JavaScript, formulários nem metadados XMP;
* cada valor passa por ``clean_text`` (remove controlos, ANSI e bidi), é convertido
  para WinAnsi (o que não existe vira ``?``) e tem ``\\``, ``(`` e ``)`` escapados,
  por isso nenhum dado consegue fechar a string e injetar operadores PDF.
"""

from __future__ import annotations

import zlib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC

from perimetro.core.sanitize import clean_text
from perimetro.reports.data import Export, FindingRow

MAX_PDF_ROWS = 2_000

PAGE_WIDTH = 842  # A4 horizontal, em pontos
PAGE_HEIGHT = 595
MARGIN = 36
TABLE_SIZE = 7.5
ROW_HEIGHT = 10.5
# Courier é monoespaçada (600/1000 em): permite truncar cada célula ao carácter exato.
_COURIER_ADVANCE = 0.6

FONTS = {
    "F1": "Helvetica",
    "F2": "Helvetica-Bold",
    "F3": "Courier",
    "F4": "Courier-Bold",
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
class _Text:
    font: str
    size: float
    x: float
    y: float
    text: str
    preformatted: bool = False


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


# --- Composição ---------------------------------------------------------------------


def _cells(r: FindingRow) -> list[str]:
    ident = r.cve or r.rule or ""
    host_port = f"[{r.ip}]:{r.port}" if ":" in r.ip else f"{r.ip}:{r.port}"
    product = " ".join(p for p in (r.product, r.version) if p) or r.service
    return [
        r.tier,
        f"{r.score:.1f}",
        "sim" if r.kev else "",
        ident,
        r.hostname,
        f"{host_port}/{r.protocol}",
        product,
        r.status.replace("_", " "),
        r.last_seen.astimezone(UTC).strftime("%Y-%m-%d"),
    ]


def _row_text(values: Sequence[str]) -> str:
    parts = [fit(v, w).ljust(w) for v, (_, w) in zip(values, COLUMNS, strict=True)]
    return (" " * _GAP).join(parts).rstrip()


def _summary(export: Export) -> list[str]:
    tiers = Counter(r.tier for r in export.rows)
    open_rows = sum(1 for r in export.rows if r.status in ("aberto", "reaberto"))
    kev = sum(1 for r in export.rows if r.kev)
    lines = [
        " · ".join(f"{t}: {tiers.get(t, 0)}" for t in ("P1", "P2", "P3", "P4")),
        f"Abertos ou reabertos: {open_rows} · Na lista KEV da CISA: {kev}",
        "Ordem: prioridade (P1 é a mais urgente) e pontuação. A prioridade segue KEV, "
        "depois EPSS, depois CVSS.",
        "Só constam serviços de ativos com autorização verificada. As provas não são "
        "incluídas neste relatório.",
    ]
    if export.truncated:
        lines.append(
            f"Atenção: o relatório inclui só os primeiros {len(export.rows)} achados. "
            "Use a exportação CSV para a lista completa."
        )
    return lines


def _layout(export: Export) -> list[list[_Text]]:
    left = MARGIN
    top = PAGE_HEIGHT - MARGIN
    bottom = MARGIN + 24
    header = _row_text([title for title, _ in COLUMNS])
    generated = export.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    pages: list[list[_Text]] = []
    page: list[_Text] = []
    y: float = top - 14
    page.append(_Text("F2", 15, left, y, "Perímetro · Relatório de exposição externa"))
    y -= 18
    page.append(_Text("F1", 10, left, y, f"Organização: {fit(export.organization, 80)}"))
    y -= 13
    page.append(_Text("F1", 10, left, y, f"Gerado em {generated} · {len(export.rows)} achados"))
    y -= 20
    for line in _summary(export):
        page.append(_Text("F1", 9, left, y, line))
        y -= 12
    y -= 10

    def table_header(at: float) -> float:
        page.append(_Text("F4", TABLE_SIZE, left, at, header, preformatted=True))
        return at - ROW_HEIGHT

    if not export.rows:
        page.append(_Text("F1", 10, left, y, "Sem achados registados."))
    else:
        y = table_header(y)
    for row in export.rows:
        if y < bottom:
            pages.append(page)
            page = []
            y = table_header(top - 14)
        page.append(_Text("F3", TABLE_SIZE, left, y, _row_text(_cells(row)), preformatted=True))
        y -= ROW_HEIGHT
    pages.append(page)

    total = len(pages)
    for number, items in enumerate(pages, start=1):
        items.append(
            _Text(
                "F1",
                7,
                left,
                MARGIN - 8,
                "Confidencial: descreve a exposição de sistemas a ataques. "
                "Partilhe só com quem precisa.",
            )
        )
        page_label = f"Página {number} de {total}"
        items.append(_Text("F1", 7, PAGE_WIDTH - MARGIN - 60, MARGIN - 8, page_label))
    return pages


# --- Serialização -------------------------------------------------------------------


def _content_stream(items: Iterable[_Text]) -> bytes:
    ops = []
    for t in items:
        text = pdf_string(t.text, 1024, collapse=not t.preformatted)
        ops.append(
            b"BT /%s %s Tf %s %s Td %s Tj ET"
            % (t.font.encode(), _num(t.size), _num(t.x), _num(t.y), text)
        )
    return b"\n".join(ops) + b"\n"


def _num(value: float) -> bytes:
    text = f"{value:.2f}".rstrip("0").rstrip(".")
    return text.encode("ascii")


def _utf16_hex(text: str) -> bytes:
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def write_pdf(pages: Sequence[Sequence[_Text]], title: str) -> bytes:
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog = add(b"")  # preenchido no fim
    pages_id = add(b"")
    font_ids = {
        name: add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
            % base.encode()
        )
        for name, base in FONTS.items()
    }
    fonts = b" ".join(b"/%s %d 0 R" % (n.encode(), i) for n, i in font_ids.items())
    kids = []
    for items in pages:
        data = zlib.compress(_content_stream(items), 9)
        content = add(
            b"<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream" % (len(data), data)
        )
        kids.append(
            add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] "
                b"/Resources << /Font << %s >> >> /Contents %d 0 R >>"
                % (pages_id, PAGE_WIDTH, PAGE_HEIGHT, fonts, content)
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
