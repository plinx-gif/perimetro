"""Domínios parecidos com o do cliente, registados por terceiros (ADR 0040).

Gera variações do domínio verificado (letra a menos, a mais, trocada, vizinha no teclado,
caracteres que se confundem, hífen, outro sufixo) e pergunta só ao DNS se existem. Nunca
se liga aos domínios encontrados: são de terceiros, fora do âmbito autorizado. Um
domínio parecido que existe é um sinal de phishing preparado; com MX, pode enviar e
receber email em nome da empresa.

Ficam de fora as variações com caracteres não ASCII (IDN): o mesmo nome em punycode
exigiria muito mais consultas por domínio, para o mesmo tipo de achado.
"""

from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

from perimetro.core.domain import _psl, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.dnscheck.lookup import Lookup, Status

MAX_CANDIDATES = 200
WORKERS = 16

_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

# Teclado QWERTY (o português também é QWERTY): teclas vizinhas.
_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_NEAR: dict[str, str] = {}
for _r, _row in enumerate(_ROWS):
    for _c, _ch in enumerate(_row):
        near = [_row[i] for i in (_c - 1, _c + 1) if 0 <= i < len(_row)]
        for _dr in (-1, 1):
            if 0 <= _r + _dr < len(_ROWS):
                other = _ROWS[_r + _dr]
                near += [other[i] for i in (_c - 1, _c, _c + 1) if 0 <= i < len(other)]
        _NEAR[_ch] = "".join(dict.fromkeys(near))

# Caracteres que se confundem à vista, em ASCII.
_LOOKS_LIKE = (
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("vv", "w"),
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("1", "l"),
    ("i", "1"),
    ("i", "l"),
    ("l", "i"),
    ("e", "3"),
    ("a", "4"),
    ("s", "5"),
    ("cl", "d"),
    ("d", "cl"),
)

# Sufixos que uma PME portuguesa e quem a imita usam mais.
_SUFFIXES = ("pt", "com", "com.pt", "eu", "net", "org", "info", "online", "co", "io")


def _valid_label(label: str) -> bool:
    return (
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(c in _ALPHABET or c == "-" for c in label)
    )


def _label_variants(label: str) -> list[str]:
    out: list[str] = []
    n = len(label)
    out += [label[:i] + label[i + 1 :] for i in range(n)]  # letra a menos
    out += [label[:i] + label[i] + label[i:] for i in range(n)]  # letra repetida
    out += [label[:i] + label[i + 1] + label[i] + label[i + 2 :] for i in range(n - 1)]
    for old, new in _LOOKS_LIKE:
        start = label.find(old)
        while start != -1:
            out.append(label[:start] + new + label[start + len(old) :])
            start = label.find(old, start + 1)
    out += [label[:i] + "-" + label[i:] for i in range(1, n)]  # hífen
    for i, ch in enumerate(label):  # tecla vizinha
        out += [label[:i] + c + label[i + 1 :] for c in _NEAR.get(ch, "")]
    return out


def candidates(domain: str, limit: int = MAX_CANDIDATES) -> list[str]:
    """Variações registáveis de ``domain``, por ordem de probabilidade de abuso: primeiro
    o mesmo nome noutro sufixo, depois os erros de escrita mais comuns."""
    try:
        name = normalize_hostname(domain)
    except InvalidDomainError:
        return []
    psl = _psl()
    registrable = psl.privatesuffix(name)
    suffix = psl.publicsuffix(name)
    if not registrable or not suffix:
        return []
    label = registrable[: -len(suffix) - 1]
    if "." in label or not _valid_label(label):
        return []
    found: list[str] = [f"{label}.{s}" for s in _SUFFIXES if s != suffix]
    found += [f"{v}.{suffix}" for v in _label_variants(label) if v != label and _valid_label(v)]
    if suffix != "com":
        found += [f"{label}-{suffix.replace('.', '-')}.com"]  # empresa-pt.com
    unique = [c for c in dict.fromkeys(found) if c != registrable]
    return unique[:limit]


def registered(lookup: Lookup, names: Iterable[str]) -> tuple[dict[str, bool], bool]:
    """Para cada nome registado, se tem MX. O segundo valor diz se todas as respostas
    foram conclusivas: só assim se pode dar um domínio parecido por desaparecido."""
    names = list(names)

    def probe(name: str) -> tuple[str, bool | None, bool]:
        ns = lookup.query(name, "NS")
        if not ns.conclusive:
            return name, None, False
        if ns.status is not Status.OK:
            return name, None, True
        mx = lookup.query(name, "MX")
        return name, mx.status is Status.OK and bool(mx.records), mx.conclusive

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(probe, names))
    found = {name: has_mx for name, has_mx, _ in results if has_mx is not None}
    return found, all(ok for _, _, ok in results)
