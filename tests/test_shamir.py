"""Break-glass da KEK com Shamir (ADR 0050)."""

from __future__ import annotations

import base64
import io
import itertools
import secrets
import uuid
from pathlib import Path

import pytest

from perimetro.core import shamir as s
from perimetro.core.crypto import load_master_key


def test_field_arithmetic() -> None:
    assert all(s._gf_mul(a, s._gf_inv(a)) == 1 for a in range(1, 256))
    assert s._gf_mul(0x57, 0x83) == 0xC1  # exemplo da FIPS-197, secção 4.2
    with pytest.raises(ZeroDivisionError):
        s._gf_inv(0)


@pytest.mark.parametrize(("n", "k"), [(2, 2), (3, 2), (5, 3), (7, 4), (16, 16)])
def test_any_k_shares_rebuild_the_key(n: int, k: int) -> None:
    kek = secrets.token_bytes(32)
    shares = s.split(kek, n, k)
    assert len({sh.index for sh in shares}) == n
    subsets = list(itertools.combinations(shares, k))[:50]
    for subset in subsets:
        assert s.combine(list(reversed(subset))) == kek
    assert s.combine(shares) == kek  # mais do que K também serve
    with pytest.raises(s.ShareError, match=f"são precisas {k}"):
        s.combine(shares[: k - 1])


def test_fewer_than_k_shares_say_nothing_about_the_secret() -> None:
    """Com K=2, uma parte é compatível com cada um dos 256 valores possíveis do byte, com
    exatamente um coeficiente cada: a distribuição é uniforme."""
    x, y = 3, 0xA7
    candidates = {}
    for a1 in range(256):  # f(x) = a0 + a1·x  =>  a0 = y - a1·x
        candidates.setdefault(y ^ s._gf_mul(a1, x), []).append(a1)
    assert len(candidates) == 256
    assert all(len(v) == 1 for v in candidates.values())


def test_text_form_round_trips_and_catches_typos() -> None:
    kek = secrets.token_bytes(32)
    shares = s.split(kek, 5, 3)
    texts = [sh.text() for sh in shares]
    assert all(t.startswith("PERIMETRO-KEK-3-") for t in texts)
    # Aceita minúsculas e espaços (ditado ao telefone, papel).
    parsed = [
        s.Share.parse(" ".join(t.lower()[i : i + 5] for i in range(0, len(t), 5))) for t in texts
    ]
    assert parsed == shares
    t = texts[0]
    pos = t.index("-", 20) + 3
    typo = t[:pos] + ("A" if t[pos] != "A" else "B") + t[pos + 1 :]
    with pytest.raises(s.ShareError, match="mal copiada"):
        s.Share.parse(typo)
    for bad in ("", "PERIMETRO-KEK-3", "OUTRO-KEK-3-1-AB-CD-EF", t.replace("-3-", "-9-")):
        with pytest.raises(s.ShareError):
            s.Share.parse(bad)


def test_mixing_sets_and_repeating_shares_is_refused() -> None:
    a = s.split(secrets.token_bytes(32), 3, 2)
    b = s.split(secrets.token_bytes(32), 3, 2)
    with pytest.raises(s.ShareError, match="diferentes"):
        s.combine([a[0], b[1]])
    with pytest.raises(s.ShareError, match="repetida"):
        s.combine([a[0], a[0]])
    forged = s.Share(2, 2, a[0].fingerprint, bytes(32))
    with pytest.raises(s.ShareError, match="não corresponde"):
        s.combine([a[0], forged])


@pytest.mark.parametrize(("n", "k"), [(1, 1), (3, 1), (2, 3), (17, 3)])
def test_split_parameters_are_checked(n: int, k: int) -> None:
    with pytest.raises(s.ShareError):
        s.split(b"x" * 32, n, k)


def test_cli_break_glass_drill(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """O ensaio da operação: partir a kek.b64 em 5, juntar 3 e abrir a KEK como o
    processador a abre."""
    kek_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
    monkeypatch.setattr("sys.stdin", io.StringIO(kek_b64 + "\n"))
    assert s.main(["partir", "--partes", "5", "--minimo", "3"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 5
    path = tmp_path / f"kek-{uuid.uuid4().hex}.b64"
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join([lines[4], "", lines[0], lines[2]])))
    assert s.main(["juntar", "--saida", str(path)]) == 0
    out = capsys.readouterr().out
    assert kek_b64 not in out and "impressão" in out  # a KEK nunca vai para o terminal
    assert path.stat().st_mode & 0o777 == 0o400
    assert path.read_text().strip() == kek_b64
    assert load_master_key("kek-1", path).key == base64.b64decode(kek_b64)

    # Não escreve por cima de uma KEK existente.
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines[:3])))
    assert s.main(["juntar", "--saida", str(path)]) == 1
    assert "erro" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines[:2])))
    assert s.main(["juntar", "--saida", str(tmp_path / "outra.b64")]) == 1
    assert "são precisas 3" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(base64.b64encode(b"curta").decode()))
    assert s.main(["partir", "--partes", "3", "--minimo", "2"]) == 1
