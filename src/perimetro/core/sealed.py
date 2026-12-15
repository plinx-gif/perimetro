"""Selagem para um destinatário (X25519 + HKDF-SHA256 + AES-256-GCM).

Quem sela só precisa da chave pública; só quem tem a chave privada abre. Usado para o
segredo HMAC dos webhooks: a API sela-o para o serviço de alertas e não o consegue
voltar a ler (ADR 0018).

Formato: chave pública efémera (32) || nonce (12) || texto cifrado com etiqueta.
O ``context`` (ex.: id do canal) entra na derivação e como AAD: um blob copiado para
outro canal não abre.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from perimetro.core.crypto import CryptoError

_INFO = b"perimetro-selado-v1"
_PUB = 32
_NONCE = 12


def _key(shared: bytes, eph_pub: bytes, recipient_pub: bytes, context: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub + recipient_pub,
        info=_INFO + b"|" + context,
    ).derive(shared)


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def seal(recipient: X25519PublicKey, context: bytes, plaintext: bytes) -> bytes:
    eph = X25519PrivateKey.generate()
    eph_pub = _raw(eph.public_key())
    key = _key(eph.exchange(recipient), eph_pub, _raw(recipient), context)
    nonce = os.urandom(_NONCE)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, context)


def open_sealed(private: X25519PrivateKey, context: bytes, blob: bytes) -> bytes:
    if len(blob) < _PUB + _NONCE + 16:
        raise CryptoError("blob selado demasiado curto")
    eph_pub, nonce, ct = blob[:_PUB], blob[_PUB : _PUB + _NONCE], blob[_PUB + _NONCE :]
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = _key(shared, eph_pub, _raw(private.public_key()), context)
        return AESGCM(key).decrypt(nonce, ct, context)
    except (InvalidTag, ValueError) as exc:
        raise CryptoError("não foi possível abrir o blob selado") from exc
