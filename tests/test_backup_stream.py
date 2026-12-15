"""Formato dos backups cifrados: integridade de ponta a ponta do fluxo."""

from __future__ import annotations

import io
import os
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from perimetro.core import backup_stream as bs
from perimetro.core.crypto import CryptoError

KEY = X25519PrivateKey.generate()
SMALL = 64


@pytest.fixture(autouse=True)
def small_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bs, "CHUNK", SMALL)


def _enc(data: bytes, holder: X25519PrivateKey = KEY) -> bytes:
    out = io.BytesIO()
    assert bs.encrypt_stream(holder.public_key(), io.BytesIO(data), out) == len(data)
    return out.getvalue()


def _dec(blob: bytes, holder: X25519PrivateKey = KEY) -> bytes:
    out = io.BytesIO()
    assert bs.decrypt_stream(holder, io.BytesIO(blob), out) == len(out.getvalue())
    return out.getvalue()


def _split(blob: bytes) -> tuple[bytes, list[bytes]]:
    (env_len,) = struct.unpack(">H", blob[16:18])
    head_len = 16 + 2 + env_len + 7
    header, rest, chunks = blob[:head_len], blob[head_len:], []
    while rest:
        (size,) = struct.unpack(">I", rest[:4])
        chunks.append(rest[: 4 + size])
        rest = rest[4 + size :]
    return header, chunks


@pytest.mark.parametrize("size", [0, 1, SMALL - 1, SMALL, SMALL + 1, 3 * SMALL, 5 * SMALL + 7])
def test_roundtrip(size: int) -> None:
    data = os.urandom(size)
    blob = _enc(data)
    assert _dec(blob) == data
    if size >= 16:
        assert data not in blob


def test_chunk_count_and_fresh_keys() -> None:
    data = os.urandom(3 * SMALL)
    a, b = _enc(data), _enc(data)
    assert a != b  # chave do ficheiro e prefixo novos em cada backup
    assert len(_split(a)[1]) == 3


def test_wrong_key_and_wrong_magic() -> None:
    blob = _enc(b"dados")
    with pytest.raises(CryptoError):
        _dec(blob, X25519PrivateKey.generate())
    with pytest.raises(CryptoError, match="não é um backup"):
        _dec(b"PK\x03\x04" + blob[4:])
    with pytest.raises(CryptoError):
        _dec(blob[:10])


def test_truncation_at_any_chunk_boundary_is_detected() -> None:
    header, chunks = _split(_enc(os.urandom(4 * SMALL + 3)))
    for keep in range(len(chunks)):
        with pytest.raises(CryptoError):
            _dec(header + b"".join(chunks[:keep]))
    with pytest.raises(CryptoError):
        _dec(header + b"".join(chunks)[:-1])


def test_reordered_duplicated_or_foreign_chunks_are_rejected() -> None:
    header, chunks = _split(_enc(os.urandom(4 * SMALL)))
    with pytest.raises(CryptoError):
        _dec(header + chunks[1] + chunks[0] + b"".join(chunks[2:]))
    with pytest.raises(CryptoError):
        _dec(header + chunks[0] + b"".join(chunks))
    other_header, other_chunks = _split(_enc(os.urandom(4 * SMALL)))
    with pytest.raises(CryptoError):
        _dec(header + other_chunks[0] + b"".join(chunks[1:]))
    # Cabeçalho de outro backup com os blocos deste.
    with pytest.raises(CryptoError):
        _dec(other_header + b"".join(chunks))


def test_trailing_data_and_bit_flips_are_rejected() -> None:
    blob = _enc(os.urandom(2 * SMALL + 5))
    with pytest.raises(CryptoError, match="dados a mais"):
        _dec(blob + b"\x00")
    for pos in (20, len(blob) // 2, len(blob) - 1):
        bad = bytearray(blob)
        bad[pos] ^= 0x01
        with pytest.raises(CryptoError):
            _dec(bytes(bad))


def test_absurd_sizes_are_rejected_before_reading() -> None:
    header, chunks = _split(_enc(b"x"))
    with pytest.raises(CryptoError, match="tamanho"):
        _dec(header + struct.pack(">I", 2**31) + b"x")
    with pytest.raises(CryptoError, match="tamanho"):
        _dec(header + struct.pack(">I", 3))
    bad_env = header[:16] + struct.pack(">H", 0) + header[18:]
    with pytest.raises(CryptoError):
        _dec(bad_env + chunks[0])
