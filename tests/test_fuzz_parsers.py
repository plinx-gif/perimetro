"""Fuzzing com Hypothesis de tudo o que lê dados controlados por terceiros.

O que um scanner devolve é controlado por quem gere o alvo (banners, títulos, XML,
JSON). As fontes TrueType vêm do repositório, mas o leitor tem de falhar de forma
controlada com qualquer ficheiro. Propriedades verificadas:

- os parsers só terminam de duas formas: resultado válido ou ScanOutputError/FontError;
  nunca outra exceção (que deixaria um passo pendurado ou um traceback nos logs);
- o resultado respeita os invariantes: IP do plano, portas 1..65535, texto sem
  caracteres de controlo nem bidi, tamanhos limitados;
- CSV e PDF continuam bem formados com qualquer texto, sem fórmulas ativas no CSV e
  sem operadores PDF fora dos três grupos permitidos.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from perimetro.core.errors import FeedValidationError, ScanOutputError
from perimetro.core.queue import EgressMessage, ResultMessage, StepMessage, decode
from perimetro.core.sanitize import _FORMULA_PREFIXES as FORMULA_PREFIXES
from perimetro.core.sanitize import csv_safe
from perimetro.intel.feeds import parse_kev
from perimetro.orchestrator.service import _refused_from_ack
from perimetro.reports import ttf
from perimetro.reports.csv_export import HEADER, render_csv
from perimetro.reports.pdf import render_pdf
from perimetro.scanners.jsonl_parsers import parse_httpx, parse_nuclei
from perimetro.scanners.nmap_parser import parse_nmap_xml

from .test_reports import _streams, assert_only_known_operators, export, row

EXAMPLES = int(os.environ.get("PERIMETRO_FUZZ_PARSER_EXAMPLES", "200"))
FUZZ = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
    database=None,
)
IP = "192.0.2.10"
_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")

# Texto hostil: controlo, bidi, ANSI, largura total, sequências de fórmula e de PDF.
_TOKENS = st.sampled_from(
    [
        *["\x1b[31m", "\u202e", "\u2066", "\x00", "\r\n", "=", "+", "@", "\uff1d"],
        *["(", ")", "\\", "BT", " Tj", "ET", "%%EOF", "endstream", "/JavaScript"],
    ]
)
HOSTILE = st.lists(
    st.one_of(st.text(st.characters(codec="utf-8"), max_size=20), _TOKENS), max_size=20
).map("".join)


def _clean(value: str, limit: int) -> None:
    assert len(value) <= limit
    assert not _FORBIDDEN.search(value), repr(value)


# --- nmap XML ------------------------------------------------------------------------


def _attr(value: str) -> str:
    return (
        value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;").replace(">", "&gt;")
    )


_XML_TEXT = st.text(st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=80)


@st.composite
def nmap_documents(draw: st.DrawFn) -> bytes:
    hosts = []
    for _ in range(draw(st.integers(0, 3))):
        addr = draw(st.sampled_from([IP, "192.0.2.11", "2001:db8::1", "x", "", "999.1.1.1"]))
        kind = draw(st.sampled_from(["ipv4", "ipv6", "mac"]))
        ports = []
        for _ in range(draw(st.integers(0, 4))):
            portid = draw(st.one_of(st.integers(-5, 70000).map(str), _XML_TEXT))
            proto = draw(st.sampled_from(["tcp", "udp", "sctp", ""]))
            fields = {k: draw(_XML_TEXT) for k in ("name", "product", "version")}
            cpe = draw(st.one_of(st.just("cpe:/a:nginx:nginx:1.18"), _XML_TEXT))
            svc = " ".join(f'{k}="{_attr(v)}"' for k, v in fields.items())
            ports.append(
                f'<port protocol="{proto}" portid="{_attr(portid)}">'
                f'<state state="{_attr(draw(_XML_TEXT))}"/>'
                f"<service {svc}><cpe>{_attr(cpe)}</cpe></service></port>"
            )
        hosts.append(
            f'<host><address addr="{_attr(addr)}" addrtype="{kind}"/>'
            f"<ports>{''.join(ports)}</ports></host>"
        )
    root = draw(st.sampled_from(["nmaprun", "nmaprun", "other"]))
    doctype = draw(
        st.sampled_from(["", "<!DOCTYPE nmaprun>", "<!DOCTYPE nmaprun [<!ENTITY x 'y'>]>"])
    )
    body = f'<?xml version="1.0"?>{doctype}<{root} scanner="nmap">{"".join(hosts)}</{root}>'
    data = body.encode("utf-8", "surrogatepass")
    # Corrupção opcional de alguns bytes.
    for pos, value in draw(
        st.lists(st.tuples(st.integers(0, 10_000), st.integers(0, 255)), max_size=3)
    ):
        if data:
            i = pos % len(data)
            data = data[:i] + bytes([value]) + data[i + 1 :]
    return data


@FUZZ
@given(st.one_of(nmap_documents(), st.binary(max_size=2000)))
@example(b"<?xml version='1.0'?><!DOCTYPE nmaprun><nmaprun/>")
@example(b"<nmaprun>" + b"<host>" * 200 + b"</nmaprun>")
def test_nmap_parser_never_crashes(data: bytes) -> None:
    try:
        result = parse_nmap_xml(data, frozenset({IP, "2001:db8::1"}))
    except ScanOutputError:
        return
    for obs in result:
        assert obs.ip in {IP, "2001:db8::1"}
        assert 1 <= obs.port <= 65535
        assert obs.protocol in {"tcp", "udp"}
        for value, limit in ((obs.state, 32), (obs.service, 64), (obs.product, 256)):
            _clean(value, limit)
        _clean(obs.version, 128)
        assert len(obs.cpes) <= 16
        for cpe in obs.cpes:
            _clean(cpe, 256)


# --- JSONL do httpx e do nuclei ------------------------------------------------------

JSON_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(2**70), 2**70),
    st.floats(allow_nan=True, allow_infinity=True),
    HOSTILE,
)
JSON_ANY = st.recursive(
    JSON_SCALAR,
    lambda inner: st.one_of(
        st.lists(inner, max_size=5), st.dictionaries(st.text(max_size=12), inner, max_size=5)
    ),
    max_leaves=20,
)


def _maybe(value: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    return st.one_of(value, JSON_ANY)


HTTPX_ROW = st.fixed_dictionaries(
    {
        "host": _maybe(st.sampled_from([IP, f"[{IP}]", "192.0.2.99", "::1"])),
        "scheme": _maybe(st.sampled_from(["http", "https"])),
        "status_code": _maybe(st.integers(0, 1000)),
        "port": _maybe(st.one_of(st.integers(-1, 70000), st.text(max_size=6))),
        "title": _maybe(HOSTILE),
        "webserver": _maybe(HOSTILE),
        "tech": _maybe(st.lists(HOSTILE, max_size=40)),
        "header": _maybe(
            st.dictionaries(st.sampled_from(["server", "strict_transport_security", "x"]), HOSTILE)
        ),
        "tls": _maybe(
            st.fixed_dictionaries(
                {
                    "tls_version": _maybe(st.sampled_from(["tls12", "tls13", "ssl30"])),
                    "not_after": _maybe(
                        st.sampled_from(["2027-01-01T00:00:00Z", "2027-01-01", "x"])
                    ),
                    "subject_an": _maybe(st.lists(HOSTILE, max_size=5)),
                    "self_signed": _maybe(st.booleans()),
                    "subject_cn": _maybe(HOSTILE),
                    "probe_status": _maybe(st.booleans()),
                }
            )
        ),
    }
)

NUCLEI_ROW = st.fixed_dictionaries(
    {
        "ip": _maybe(st.just(IP)),
        "template-id": _maybe(st.sampled_from(["git-config", "CVE-2024-3400", "a b", ""])),
        "info": _maybe(
            st.fixed_dictionaries(
                {
                    "name": _maybe(HOSTILE),
                    "severity": _maybe(st.sampled_from(["info", "low", "critical", "x"])),
                    "tags": _maybe(st.lists(HOSTILE, max_size=20)),
                    "classification": _maybe(
                        st.fixed_dictionaries(
                            {
                                "cve-id": _maybe(
                                    st.lists(st.sampled_from(["CVE-2024-3400", "cve-1-1", "x"]))
                                ),
                                "cvss-score": _maybe(st.floats(-1, 11)),
                            }
                        )
                    ),
                }
            )
        ),
        "matched-at": _maybe(
            st.sampled_from(
                [f"https://{IP}:8443/x", "javascript:alert(1)", "http://u:p@h/", "//h", ""]
            )
        ),
        "port": _maybe(st.integers(-1, 70000)),
        "extracted-results": _maybe(st.lists(HOSTILE, max_size=20)),
    }
)


def _jsonl(rows: list[Any], junk: bytes) -> bytes:
    lines = [json.dumps(r, allow_nan=True).encode() for r in rows]
    return b"\n".join(lines) + junk


@FUZZ
@given(st.lists(HTTPX_ROW, max_size=4), st.sampled_from([b"", b"\n", b"\n{", b"\xff", b"\n[]"]))
def test_httpx_parser_never_crashes(rows: list[Any], junk: bytes) -> None:
    try:
        result = parse_httpx(_jsonl(rows, junk), IP)
    except ScanOutputError:
        return
    for obs in result:
        assert obs.ip == IP
        assert 1 <= obs.port <= 65535
        assert 100 <= obs.status_code <= 599
        _clean(obs.title, 256)
        _clean(obs.webserver, 256)
        assert len(obs.technologies) <= 32
        for value in obs.headers.values():
            _clean(value, 512)
        if obs.tls is not None:
            assert obs.tls.not_after.tzinfo is not None
            for name in obs.tls.subject_an:
                _clean(name, 253)


@FUZZ
@given(st.lists(NUCLEI_ROW, max_size=4), st.sampled_from([b"", b"\n", b"\n{", b"\xff"]))
def test_nuclei_parser_never_crashes(rows: list[Any], junk: bytes) -> None:
    try:
        result = parse_nuclei(_jsonl(rows, junk), IP)
    except ScanOutputError:
        return
    for match in result:
        assert match.ip == IP
        assert 1 <= match.port <= 65535
        assert match.matched_at == "" or match.matched_at.startswith(("http://", "https://"))
        assert "@" not in match.matched_at.split("/")[2] if match.matched_at else True
        _clean(match.name, 256)
        for value in match.extracted:
            # Nunca guarda o valor extraído inteiro: só 4 caracteres e o tamanho.
            assert value == "…" or re.fullmatch(r"(?s).{4}… \(\d+ car\.\)", value), value
        assert match.cvss_score is None or 0 <= match.cvss_score <= 10


@FUZZ
@given(st.binary(max_size=4000))
def test_jsonl_parsers_with_raw_bytes(data: bytes) -> None:
    for parser in (parse_httpx, parse_nuclei):
        with contextlib.suppress(ScanOutputError):
            parser(data, IP)


# --- Leitor TrueType -------------------------------------------------------------------

_FONT_NAME, (_PS_NAME, _) = next(iter(ttf.PINNED.items()))
_FONT = (Path(ttf.__file__).parent / "fonts" / _FONT_NAME).read_bytes()


@settings(FUZZ, max_examples=max(EXAMPLES // 2, 20))
@given(
    st.lists(st.tuples(st.integers(0, 4096), st.integers(0, 255)), min_size=1, max_size=8),
    st.one_of(st.none(), st.integers(0, len(_FONT))),
)
def test_truetype_reader_fails_closed(changes: list[tuple[int, int]], cut: int | None) -> None:
    # As mutações caem no cabeçalho e no diretório de tabelas, onde estão os offsets.
    data = bytearray(_FONT if cut is None else _FONT[:cut])
    for pos, value in changes:
        if data:
            data[pos % len(data)] = value
    try:
        font = ttf.parse(bytes(data), _PS_NAME)
    except ttf.FontError:
        return
    assert len(font.widths) == 224
    # Larguras de 16 bits escaladas para 1000/unitsPerEm (unitsPerEm >= 16).
    assert all(0 <= w <= 65535 * 1000 // 16 + 1 for w in font.widths)


@settings(FUZZ, max_examples=max(EXAMPLES // 2, 20))
@given(st.binary(max_size=2000))
def test_truetype_reader_with_random_bytes(data: bytes) -> None:
    with contextlib.suppress(ttf.FontError):
        ttf.parse(data, _PS_NAME)


# --- CSV e PDF com texto hostil ------------------------------------------------------

ROW_TEXT = st.fixed_dictionaries(
    {k: HOSTILE for k in ("hostname", "service", "product", "version", "rule", "cve")}
)


@FUZZ
@given(st.lists(ROW_TEXT, min_size=1, max_size=4), HOSTILE)
def test_csv_stays_well_formed_and_inert(texts: list[dict[str, str]], org: str) -> None:
    rows = [replace(row(), **t) for t in texts]
    data = render_csv(export(*rows, org=org))
    parsed = list(csv.reader(io.StringIO(data.decode("utf-8")[1:], newline=""), delimiter=";"))
    assert parsed[0] == list(HEADER)
    assert len(parsed) == len(rows) + 1
    for record in parsed[1:]:
        assert len(record) == len(HEADER)
        for cell in record:
            # Nenhuma célula começa por um prefixo de fórmula: ou foi neutralizada com
            # apóstrofo, ou já era inerte.
            assert not cell.startswith(FORMULA_PREFIXES), repr(cell)
            assert csv_safe(cell) == cell or cell.startswith("'"), repr(cell)


@settings(FUZZ, max_examples=max(EXAMPLES // 4, 15))
@given(st.lists(ROW_TEXT, min_size=1, max_size=3), HOSTILE)
def test_pdf_stays_well_formed_with_hostile_text(texts: list[dict[str, str]], org: str) -> None:
    rows = [replace(row(score=Decimal("50")), **t) for t in texts]
    pdf = render_pdf(export(*rows, org=org))
    assert pdf.startswith(b"%PDF-1.") and pdf.rstrip().endswith(b"%%EOF")
    for name in (b"/JavaScript", b"/JS", b"/OpenAction", b"/URI", b"/Launch", b"/EmbeddedFile"):
        assert name not in pdf
    streams = _streams(pdf)
    assert streams
    for stream in streams:
        assert_only_known_operators(stream)


# --- Mensagens das filas e JSON de terceiros -------------------------------------------

_DEEP = [b"[" * 50_000, b'{"a":' * 30_000, b"[" * 2_000 + b"]" * 2_000]


@pytest.mark.parametrize("raw", _DEEP)
def test_queue_messages_nested_too_deep_are_value_errors(raw: bytes) -> None:
    # Achado do passo 3.2: RecursionError não é ValueError e derrubava o ciclo dos
    # serviços (processador, worker, egress) com uma única mensagem venenosa.
    for model in (ResultMessage, StepMessage, EgressMessage):
        try:
            decode(raw, model)
        except ValueError:
            continue
        raise AssertionError("aceitou")


@FUZZ
@given(st.one_of(st.binary(max_size=3000), JSON_ANY.map(lambda v: json.dumps(v).encode())))
def test_queue_decode_only_raises_value_error(raw: bytes) -> None:
    for model in (ResultMessage, StepMessage, EgressMessage):
        with contextlib.suppress(ValueError):
            decode(raw, model)


def test_kev_feed_nested_too_deep_is_rejected() -> None:
    with pytest.raises(FeedValidationError):
        parse_kev(b"[" * 50_000)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, []),
        (b"[" * 50_000, []),
        (b"[]", []),
        (b'{"refused_cooldown": "x"}', []),
        (b'{"refused_cooldown": [1, "192.0.2.1", {"a": 1}]}', ["192.0.2.1"]),
    ],
)
def test_orchestrator_ack_is_read_defensively(raw: bytes | None, expected: list[str]) -> None:
    assert _refused_from_ack(raw) == expected


def test_unhashable_enum_values_are_scan_output_errors() -> None:
    # Achado do passo 3.2: "severity": [] ou "tls_version": {} davam TypeError.
    nuclei = {
        "ip": IP,
        "template-id": "git-config",
        "info": {"name": "x", "severity": []},
        "matched-at": f"https://{IP}/",
    }
    httpx = {
        "host": IP,
        "scheme": "https",
        "status_code": 200,
        "port": 443,
        "tls": {"tls_version": {"a": 1}, "not_after": "2027-01-01T00:00:00Z"},
    }
    with pytest.raises(ScanOutputError):
        parse_nuclei(json.dumps(nuclei).encode(), IP)
    with pytest.raises(ScanOutputError):
        parse_httpx(json.dumps(httpx).encode(), IP)
