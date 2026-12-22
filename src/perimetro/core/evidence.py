"""Contrato entre a API e o processador para mostrar a prova de um achado (ADR 0053)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from perimetro.core.sanitize import clean_text

MAX_PER_HOUR = 60  # provas abertas por organização
MAX_FIELDS = 12
MAX_ITEMS = 20
MAX_VALUE = 1024

# Nome legível de cada campo gravado pelo processador, pela ordem em que se lê.
_LABELS = {
    "nome": "Teste",
    "template": "Template do nuclei",
    "verificacao": "Verificação",
    "gravidade": "Gravidade no template",
    "url": "Endereço testado",
    "caminho": "Caminho",
    "detalhe": "Observado",
    "extraido": "Extraído (mascarado)",
    "amostra": "Amostra (mascarada)",
    "impressao": "Impressão digital do valor",
    "ficheiros": "Ficheiros no source map",
    "codigo_fonte": "Inclui código-fonte",
    "tags": "Etiquetas",
}


def seal_context(request_id: uuid.UUID, org_id: uuid.UUID, finding_id: uuid.UUID) -> bytes:
    """Liga o conteúdo selado ao pedido, à organização e ao achado: copiado para outra
    linha, não abre."""
    return f"prova|{request_id}|{org_id}|{finding_id}".encode()


def _text(value: object) -> str:
    if isinstance(value, bool):
        return "sim" if value else "não"
    return clean_text(value if isinstance(value, str) else str(value), MAX_VALUE)


def readable_fields(plain: bytes) -> list[tuple[str, list[str]]]:
    """(nome, valores) de uma prova decifrada. As provas trazem texto escolhido por quem
    gere o alvo: tudo é limpo e truncado outra vez, e só saem os campos conhecidos."""
    data: Any = json.loads(plain)
    if not isinstance(data, dict):
        raise ValueError("prova com formato inesperado")  # noqa: TRY004 - tratado como prova ilegível
    out: list[tuple[str, list[str]]] = []
    for key, label in _LABELS.items():
        value = data.get(key)
        items = value[:MAX_ITEMS] if isinstance(value, list) else [value]
        texts = [t for t in (_text(v) for v in items if v is not None) if t]
        if texts:
            out.append((label, texts))
    return out[:MAX_FIELDS]
