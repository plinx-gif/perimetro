"""Cifra de envelope por tenant (AES-256-GCM).

Objetivo: um dump da base de dados, sozinho, não entrega as provas dos achados (pedidos,
respostas, excertos) de nenhum cliente. Cada organização tem uma chave de dados (DEK)
aleatória, guardada na BD apenas embrulhada pela chave mestra (KEK). A KEK vive fora da
BD (ficheiro ou segredo do orquestrador) e nunca é escrita nela.

Ligações criptográficas (AAD):

* DEK embrulhada: ``perimetro-dek|v1|<kek_id>|<org_id>``; uma DEK copiada para outra
  organização não desembrulha.
* Campo cifrado: ``perimetro-field|v1|<org_id>|<tabela.coluna>|<id da linha>``; um
  ciphertext movido para outra linha, coluna ou organização falha a autenticação.

O que isto NÃO garante: proteção contra quem tenha a KEK e a BD ao mesmo tempo (por
exemplo, compromisso do anfitrião da API), nem confidencialidade de metadados em claro
(nomes de anfitrião, IP, CVE, prioridade), que ficam em claro para pesquisa e ordenação.
"""

from __future__ import annotations

import base64
import os
import secrets
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12
_FORMAT_V1 = b"\x01"
_KEK_ID_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class CryptoError(Exception):
    """Falha de cifra ou decifra. Nunca inclui material de chave na mensagem."""


@dataclass(frozen=True, slots=True, repr=False)
class MasterKey:
    """KEK atual. ``previous`` só existe durante uma rotação: abre as DEK que ainda
    estão embrulhadas pela KEK antiga; as novas DEK usam sempre a atual."""

    kek_id: str
    key: bytes
    previous: MasterKey | None = None

    def __post_init__(self) -> None:
        if len(self.key) != KEY_BYTES:
            raise CryptoError("a KEK tem de ter 32 bytes")
        if not 1 <= len(self.kek_id) <= 32 or not set(self.kek_id) <= _KEK_ID_ALLOWED:
            raise CryptoError("kek_id inválido")
        prev = self.previous
        if prev is not None and (prev.previous is not None or prev.kek_id == self.kek_id):
            raise CryptoError("KEK anterior inválida")

    def for_id(self, kek_id: object) -> MasterKey | None:
        if kek_id == self.kek_id:
            return self
        if self.previous is not None and kek_id == self.previous.kek_id:
            return self.previous
        return None

    def __repr__(self) -> str:
        return f"MasterKey(kek_id={self.kek_id!r}, key=<oculta>)"


def load_master_key(kek_id: str, path: Path) -> MasterKey:
    """Lê a KEK (base64) de um ficheiro do utilizador corrente com permissões 0400/0600."""
    info = path.stat()
    if info.st_uid != os.getuid():
        raise CryptoError("o ficheiro da KEK tem de pertencer ao utilizador do serviço")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise CryptoError("o ficheiro da KEK não pode ser legível por grupo ou outros")
    try:
        key = base64.b64decode(path.read_text("ascii").strip(), validate=True)
    except (ValueError, UnicodeDecodeError) as exc:
        raise CryptoError("KEK mal formada") from exc
    return MasterKey(kek_id=kek_id, key=key)


def _dek_aad(kek_id: str, org_id: uuid.UUID) -> bytes:
    return f"perimetro-dek|v1|{kek_id}|{org_id}".encode()


def _field_aad(org_id: uuid.UUID, field: str, row_id: uuid.UUID) -> bytes:
    return f"perimetro-field|v1|{org_id}|{field}|{row_id}".encode()


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(NONCE_BYTES)
    return _FORMAT_V1 + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < 1 + NONCE_BYTES + 16 or blob[:1] != _FORMAT_V1:
        raise CryptoError("ciphertext inválido")
    nonce = blob[1 : 1 + NONCE_BYTES]
    try:
        return AESGCM(key).decrypt(nonce, blob[1 + NONCE_BYTES :], aad)
    except InvalidTag as exc:
        raise CryptoError("autenticação falhou") from exc


def wrap_new_dek(master: MasterKey, org_id: uuid.UUID) -> bytes:
    """Gera uma DEK nova para a organização e devolve-a embrulhada pela KEK."""
    return _seal(master.key, AESGCM.generate_key(bit_length=256), _dek_aad(master.kek_id, org_id))


def rewrap_dek(old: MasterKey, new: MasterKey, org_id: uuid.UUID, wrapped: bytes) -> bytes:
    """Rotação: abre a DEK com a KEK antiga e embrulha a MESMA DEK com a nova. Os dados
    cifrados com a DEK não mudam. Confirma que o resultado abre antes de o devolver."""
    dek = _open(old.key, wrapped, _dek_aad(old.kek_id, org_id))
    if len(dek) != KEY_BYTES:
        raise CryptoError("DEK inválida")
    blob = _seal(new.key, dek, _dek_aad(new.kek_id, org_id))
    if _open(new.key, blob, _dek_aad(new.kek_id, org_id)) != dek:
        raise CryptoError("re-embrulho inconsistente")
    return blob


@dataclass(frozen=True, slots=True, repr=False)
class TenantCipher:
    org_id: uuid.UUID
    _dek: bytes

    @classmethod
    def unwrap(cls, master: MasterKey, org_id: uuid.UUID, wrapped: bytes) -> TenantCipher:
        dek = _open(master.key, wrapped, _dek_aad(master.kek_id, org_id))
        if len(dek) != KEY_BYTES:
            raise CryptoError("DEK inválida")
        return cls(org_id=org_id, _dek=dek)

    def encrypt(self, field: str, row_id: uuid.UUID, plaintext: bytes) -> bytes:
        return _seal(self._dek, plaintext, _field_aad(self.org_id, field, row_id))

    def decrypt(self, field: str, row_id: uuid.UUID, blob: bytes) -> bytes:
        return _open(self._dek, blob, _field_aad(self.org_id, field, row_id))

    def __repr__(self) -> str:
        return f"TenantCipher(org_id={self.org_id}, dek=<oculta>)"
