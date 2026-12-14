"""Carregamento de chaves públicas Ed25519 (keyring) de um diretório só de leitura."""

from __future__ import annotations

import re
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from perimetro.core.manifest import KEY_ID_PATTERN, Keyring

MAX_KEYS = 16


def load_keyring(directory: Path) -> Keyring:
    keys: dict[str, Ed25519PublicKey] = {}
    for path in sorted(directory.glob("*.pub"))[:MAX_KEYS]:
        key_id = path.stem
        if not re.fullmatch(KEY_ID_PATTERN, key_id):
            raise ValueError(f"nome de chave inválido: {key_id[:40]!r}")
        key = load_pem_public_key(path.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError(f"a chave {key_id} não é Ed25519")
        keys[key_id] = key
    if not keys:
        raise ValueError("keyring vazio")
    return keys
