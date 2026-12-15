"""Cifra de backups em fluxo, para uma chave pública (ADR 0020).

O servidor só tem a chave pública de backup: consegue criar backups, não os consegue
ler. A chave privada fica fora do servidor (cofre do operador) e só é usada na reposição.

Formato (versão 1):

    MAGIC (16) | tamanho do envelope (2, big-endian) | envelope | prefixo de nonce (7)
    blocos: tamanho do ciphertext (4, big-endian) | ciphertext AES-256-GCM

* O envelope é a chave do ficheiro (32 bytes aleatórios) selada com X25519 + HKDF +
  AES-GCM para a chave pública (``core.sealed``), com o MAGIC como contexto.
* Cada bloco tem até 1 MiB de texto. O nonce é ``prefixo | número do bloco (4) |
  último (1)`` e o AAD é todo o cabeçalho: blocos trocados de ordem, repetidos,
  copiados de outro backup, cortados no fim ou com dados a mais são recusados
  (construção STREAM, Hoang, Reyhanitabar, Rogaway e Vizár, 2015).
"""

from __future__ import annotations

import secrets
import struct
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from perimetro.core.crypto import CryptoError
from perimetro.core.sealed import open_sealed, seal

MAGIC = b"PERIMETRO-BKP-v1"
CHUNK = 1 << 20
_PREFIX = 7
_MAX_ENVELOPE = 256
_MAX_CHUNKS = 2**32 - 1


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    if index > _MAX_CHUNKS:
        raise CryptoError("backup demasiado grande")
    return prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")


def _read_full(src: BinaryIO, size: int) -> bytes:
    """Lê exatamente ``size`` bytes, ou menos só no fim do ficheiro."""
    out = bytearray()
    while len(out) < size:
        part = src.read(size - len(out))
        if not part:
            break
        out += part
    return bytes(out)


def encrypt_stream(recipient: X25519PublicKey, src: BinaryIO, dst: BinaryIO) -> int:
    """Cifra ``src`` para ``dst``. Devolve o número de bytes de texto cifrados."""
    file_key = AESGCM.generate_key(bit_length=256)
    envelope = seal(recipient, MAGIC, file_key)
    prefix = secrets.token_bytes(_PREFIX)
    header = MAGIC + struct.pack(">H", len(envelope)) + envelope + prefix
    dst.write(header)
    aead = AESGCM(file_key)
    total = 0
    index = 0
    current = _read_full(src, CHUNK)
    while True:
        following = _read_full(src, CHUNK) if len(current) == CHUNK else b""
        last = not following
        ct = aead.encrypt(_nonce(prefix, index, last), current, header)
        dst.write(struct.pack(">I", len(ct)) + ct)
        total += len(current)
        if last:
            return total
        current = following
        index += 1


def _open_chunk(
    aead: AESGCM, prefix: bytes, index: int, ct: bytes, header: bytes
) -> tuple[bytes, bool]:
    for last in (False, True):
        try:
            return aead.decrypt(_nonce(prefix, index, last), ct, header), last
        except InvalidTag:
            continue
    raise CryptoError("bloco adulterado, fora de ordem ou de outro backup")


def decrypt_stream(private: X25519PrivateKey, src: BinaryIO, dst: BinaryIO) -> int:
    """Decifra e verifica. Escreve em ``dst`` bloco a bloco: quem repõe tem de tratar
    uma exceção a meio como reposição falhada (o pg_restore corre numa BD nova)."""
    magic = _read_full(src, len(MAGIC))
    if magic != MAGIC:
        raise CryptoError("não é um backup do Perímetro (ou versão desconhecida)")
    raw_len = _read_full(src, 2)
    if len(raw_len) != 2:
        raise CryptoError("cabeçalho truncado")
    (env_len,) = struct.unpack(">H", raw_len)
    if not 0 < env_len <= _MAX_ENVELOPE:
        raise CryptoError("cabeçalho inválido")
    envelope = _read_full(src, env_len)
    prefix = _read_full(src, _PREFIX)
    if len(envelope) != env_len or len(prefix) != _PREFIX:
        raise CryptoError("cabeçalho truncado")
    header = magic + raw_len + envelope + prefix
    file_key = open_sealed(private, MAGIC, envelope)
    aead = AESGCM(file_key)
    total = 0
    index = 0
    while True:
        raw = _read_full(src, 4)
        if len(raw) != 4:
            raise CryptoError("backup truncado: falta o último bloco")
        (size,) = struct.unpack(">I", raw)
        if not 16 <= size <= CHUNK + 16:
            raise CryptoError("bloco com tamanho inválido")
        ct = _read_full(src, size)
        if len(ct) != size:
            raise CryptoError("backup truncado")
        plain, last = _open_chunk(aead, prefix, index, ct, header)
        dst.write(plain)
        total += len(plain)
        if last:
            if src.read(1):
                raise CryptoError("dados a mais depois do último bloco")
            return total
        index += 1
