import pytest

from perimetro.core.domain import is_within_scope, normalize_hostname, normalize_registrable_scope
from perimetro.core.errors import InvalidDomainError


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Exemplo.PT", "exemplo.pt"),
        ("exemplo.pt.", "exemplo.pt"),
        ("  www.exemplo.pt ", "www.exemplo.pt"),
        ("bücher.pt", "xn--bcher-kva.pt"),
        (chr(0xFF45) + "xemplo.pt", "exemplo.pt"),  # fullwidth normalizado por UTS-46
    ],
)
def test_normalize_valid(raw, expected):
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        ".",
        "localhost",
        "exemplo",
        "https://exemplo.pt",
        "exemplo.pt/admin",
        "exemplo.pt:8443",
        "user@exemplo.pt",
        "*.exemplo.pt",
        "1.2.3.4",
        "-a.exemplo.pt",
        "a_b.exemplo.pt",
        "exem plo.pt",
        "exemplo.pt\x00.evil.com",
        "a" * 64 + ".pt",
        ".".join(["a" * 60] * 5),
        None,
        123,
        "x" * 2000,
        "[::1]",
    ],
)
def test_normalize_rejects(raw):
    with pytest.raises(InvalidDomainError):
        normalize_hostname(raw)


@pytest.mark.parametrize("raw", ["gov.pt", "pt", "github.io", "co.uk", "foo.local", "x.internal"])
def test_scope_rejects_public_suffix_and_unknown_tld(raw):
    with pytest.raises(InvalidDomainError):
        normalize_registrable_scope(raw)


@pytest.mark.parametrize("raw", ["exemplo.pt", "loja.exemplo.pt", "cliente.github.io", "b.co.uk"])
def test_scope_accepts_registrable(raw):
    assert normalize_registrable_scope(raw) == raw


def test_scope_boundary():
    assert is_within_scope("exemplo.pt", "exemplo.pt")
    assert is_within_scope("a.b.exemplo.pt", "exemplo.pt")
    assert not is_within_scope("mauexemplo.pt", "exemplo.pt")
    assert not is_within_scope("exemplo.pt", "loja.exemplo.pt")  # subárvore não autoriza o pai
    assert not is_within_scope("exemplo.pt.evil.com", "exemplo.pt")
