"""KEK num KMS: o motor Transit do OpenBao ou do HashiCorp Vault (ADR 0041).

Com a KEK num ficheiro, quem lê o disco do anfitrião e a BD tem tudo. Com o Transit, a
KEK nunca sai do KMS: o serviço envia a DEK e recebe-a embrulhada (e o inverso), com uma
credencial que se pode revogar, e cada uso fica na auditoria do KMS.

* A chave do Transit é "derived": o contexto de cada pedido é a organização, por isso a
  DEK de uma organização copiada para outra não desembrulha (o mesmo papel que o AAD
  tem na KEK local).
* Rodar a chave no KMS cria uma versão nova; as DEK antigas continuam a abrir e
  ``rewrap`` passa-as para a versão nova sem que a DEK saia do KMS.
* O token vem de um ficheiro (escrito pelo agente do OpenBao/Vault, que o renova) e é
  lido a cada pedido.

Formato guardado em ``tenant_keys.wrapped_dek``: ``0x02`` seguido do ciphertext do
Transit (``vault:vN:...``) em ASCII. A KEK local usa ``0x01``.
"""

from __future__ import annotations

import base64
import binascii
import re
import ssl
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from perimetro.core.crypto import (
    KEY_BYTES,
    CryptoError,
    Kek,
    KmsUnavailableError,
    load_master_key,
)

FORMAT = b"\x02"
MAX_RESPONSE = 64 * 1024
TIMEOUT = 10.0
_CIPHERTEXT = re.compile(r"^vault:v[0-9]{1,6}:[A-Za-z0-9+/]+={0,2}$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def _context(org_id: uuid.UUID) -> str:
    return base64.b64encode(f"perimetro-dek|v1|{org_id}".encode()).decode()


@dataclass(frozen=True, slots=True, repr=False)
class VaultTransit:
    """KEK no Transit. ``kek_id`` identifica-a na BD (por exemplo "kms-perimetro")."""

    kek_id: str
    addr: str
    key_name: str
    token_file: Path
    mount: str = "transit"
    tls: ssl.SSLContext | None = None
    previous: Kek | None = None  # só durante a passagem de uma KEK local para o KMS
    allow_http: bool = False  # só laboratório e testes, nunca em produção
    transport: httpx.BaseTransport | None = None

    def __post_init__(self) -> None:
        parts = urlsplit(self.addr)
        if parts.scheme != "https" and not (self.allow_http and parts.scheme == "http"):
            raise CryptoError("o endereço do KMS tem de ser https")
        if not parts.hostname or parts.path not in ("", "/") or parts.query or parts.username:
            raise CryptoError("endereço do KMS inválido")
        if not (_NAME.match(self.key_name) and _NAME.match(self.mount)):
            raise CryptoError("nome de chave ou de motor inválido")
        if not 1 <= len(self.kek_id) <= 32 or not re.fullmatch(r"[a-z0-9-]+", self.kek_id):
            raise CryptoError("kek_id inválido")
        if self.previous is not None and self.previous.kek_id == self.kek_id:
            raise CryptoError("KEK anterior inválida")

    def for_id(self, kek_id: object) -> Kek | None:
        if kek_id == self.kek_id:
            return self
        if self.previous is not None and kek_id == self.previous.kek_id:
            return self.previous
        return None

    def wrap(self, dek: bytes, org_id: uuid.UUID) -> bytes:
        if len(dek) != KEY_BYTES:
            raise CryptoError("DEK inválida")
        data = self._post("encrypt", {"plaintext": base64.b64encode(dek).decode()}, org_id)
        return FORMAT + self._ciphertext(data).encode("ascii")

    def unwrap(self, blob: bytes, org_id: uuid.UUID) -> bytes:
        data = self._post("decrypt", {"ciphertext": self._stored(blob)}, org_id)
        plain = data.get("plaintext")
        try:
            dek = base64.b64decode(str(plain), validate=True)
        except (binascii.Error, ValueError):
            raise CryptoError("resposta do KMS inválida") from None
        if len(dek) != KEY_BYTES:
            raise CryptoError("DEK inválida")
        return dek

    def rewrap(self, blob: bytes, org_id: uuid.UUID) -> bytes:
        """Passa a DEK para a versão mais recente da chave, sem a tirar do KMS."""
        data = self._post("rewrap", {"ciphertext": self._stored(blob)}, org_id)
        return FORMAT + self._ciphertext(data).encode("ascii")

    @staticmethod
    def version(blob: bytes) -> int:
        """Versão da chave do KMS que embrulhou a DEK (para saber o que falta rodar)."""
        return int(VaultTransit._stored(blob).split(":", 2)[1][1:])

    @staticmethod
    def _stored(blob: bytes) -> str:
        if blob[:1] != FORMAT:
            raise CryptoError("DEK não foi embrulhada pelo KMS")
        try:
            text = blob[1:].decode("ascii")
        except UnicodeDecodeError:
            raise CryptoError("DEK do KMS mal formada") from None
        if len(text) > 512 or not _CIPHERTEXT.match(text):
            raise CryptoError("DEK do KMS mal formada")
        return text

    @staticmethod
    def _ciphertext(data: dict[str, Any]) -> str:
        text = data.get("ciphertext")
        if not isinstance(text, str) or len(text) > 512 or not _CIPHERTEXT.match(text):
            raise CryptoError("resposta do KMS inválida")
        return text

    def _post(self, op: str, body: dict[str, str], org_id: uuid.UUID) -> dict[str, Any]:
        try:
            token = self.token_file.read_text("ascii").strip()
        except (OSError, UnicodeDecodeError):
            raise KmsUnavailableError("token do KMS ilegível") from None
        if not token or any(c.isspace() for c in token):
            raise KmsUnavailableError("token do KMS vazio ou inválido")
        url = f"{self.addr.rstrip('/')}/v1/{self.mount}/{op}/{quote(self.key_name)}"
        payload = {**body, "context": _context(org_id)}
        try:
            with httpx.Client(
                verify=self.tls if self.tls is not None else True,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(TIMEOUT),
                transport=self.transport,
            ) as client:
                response = client.post(url, json=payload, headers={"X-Vault-Token": token})
        except httpx.HTTPError as exc:
            raise KmsUnavailableError(f"KMS sem resposta: {type(exc).__name__}") from None
        if response.status_code >= 500 or response.status_code == 429:
            raise KmsUnavailableError(f"KMS respondeu {response.status_code}")
        if response.status_code != 200:
            # 400 (contexto errado, ciphertext adulterado), 403 (token sem permissão).
            raise CryptoError(f"KMS recusou o pedido ({response.status_code})")
        if len(response.content) > MAX_RESPONSE:
            raise CryptoError("resposta do KMS demasiado grande")
        try:
            data = response.json().get("data")
        except (ValueError, AttributeError):
            raise CryptoError("resposta do KMS inválida") from None
        if not isinstance(data, dict):
            raise CryptoError("resposta do KMS inválida")
        return data

    def __repr__(self) -> str:
        return f"VaultTransit(kek_id={self.kek_id!r}, chave={self.key_name!r}, token=<oculto>)"


def kek_from_env(env: Mapping[str, str]) -> Kek:
    """A KEK configurada: no KMS, com ``PERIMETRO_KMS_ADDR``; senão, o ficheiro
    ``PERIMETRO_KEK_FILE``. ``PERIMETRO_KEK_PREVIOUS_*`` só durante uma rotação ou a
    passagem para o KMS (a KEK anterior é sempre um ficheiro)."""
    previous: Kek | None = None
    if env.get("PERIMETRO_KEK_PREVIOUS_FILE"):
        previous = load_master_key(
            env["PERIMETRO_KEK_PREVIOUS_ID"], Path(env["PERIMETRO_KEK_PREVIOUS_FILE"])
        )
    if env.get("PERIMETRO_KMS_ADDR"):
        tls = None
        if env.get("PERIMETRO_KMS_CA_FILE"):
            tls = ssl.create_default_context(cafile=env["PERIMETRO_KMS_CA_FILE"])
        lab = env.get("PERIMETRO_ALLOW_LAB") == "1"
        return VaultTransit(
            kek_id=env.get("PERIMETRO_KEK_ID", "kms-1"),
            addr=env["PERIMETRO_KMS_ADDR"],
            key_name=env.get("PERIMETRO_KMS_KEY", "perimetro"),
            mount=env.get("PERIMETRO_KMS_MOUNT", "transit"),
            token_file=Path(env["PERIMETRO_KMS_TOKEN_FILE"]),
            tls=tls,
            previous=previous,
            allow_http=lab and env.get("PERIMETRO_KMS_ALLOW_HTTP") == "1",
        )
    master = load_master_key(env.get("PERIMETRO_KEK_ID", "kek-1"), Path(env["PERIMETRO_KEK_FILE"]))
    return master if previous is None else replace(master, previous=previous)
