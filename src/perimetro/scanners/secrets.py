"""Catálogo de segredos que não devem estar no código servido a quem visita o site.

Funções puras, sem rede. O ``jsscan`` aplica-as ao HTML, aos scripts e aos source maps
do próprio site; o processador volta a validar o resultado.

Regras de desenho (ADR 0035):

* Só formatos com prefixo ou estrutura própria (falsos positivos raros). Nada de
  "qualquer cadeia com muita entropia".
* O segredo nunca sai do worker: só o tipo, onde estava, uma impressão SHA-256 (para
  saber se é o mesmo segredo de um scan para o outro) e uma amostra com o prefixo e os
  dois últimos caracteres.
* Nunca se testa uma chave no fornecedor. Seria usar uma credencial de terceiros.
* Expressões sem repetições aninhadas: o texto vem do alvo (sem ReDoS).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass

MAX_TEXT = 8 * 1024 * 1024
SCORE = {"P1": 92.0, "P2": 72.0, "P3": 50.0, "P4": 30.0}
DEADLINE = {"P1": 3, "P2": 7, "P3": 30, "P4": 90}
MAX_MATCHES = 50  # por documento


@dataclass(frozen=True, slots=True)
class SecretKind:
    rule: str  # "segredo-" + isto é a regra do achado
    name: str
    tier: str
    pattern: re.Pattern[str]
    prefix: int  # caracteres do início que não são segredo (mostrados na amostra)
    fix: str


def _k(  # noqa: PLR0913, PLR0917 - só para o catálogo abaixo
    rule: str, name: str, tier: str, regex: str, prefix: int, fix: str
) -> SecretKind:
    return SecretKind(rule, name, tier, re.compile(regex), prefix, fix)


_REVOKE = "Revogar a chave no fornecedor, criar uma nova e passá-la para o servidor"
CATALOG: tuple[SecretKind, ...] = (
    _k(
        "chave-privada",
        "Chave privada (PEM)",
        "P1",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        0,
        "Retirar o ficheiro do site, considerar a chave comprometida e substituí-la",
    ),
    _k(
        "stripe",
        "Chave secreta da Stripe (live)",
        "P1",
        r"\b[rs]k_live_[0-9A-Za-z]{24,99}\b",
        8,
        _REVOKE + " (no browser só a chave pk_live)",
    ),
    _k(
        "github",
        "Token do GitHub",
        "P1",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b",
        4,
        _REVOKE,
    ),
    _k("gitlab", "Token do GitLab", "P1", r"\bglpat-[A-Za-z0-9_-]{20}\b", 6, _REVOKE),
    _k("npm", "Token do npm", "P1", r"\bnpm_[A-Za-z0-9]{36}\b", 4, _REVOKE),
    _k("slack-token", "Token do Slack", "P1", r"\bxox[abposr]-[A-Za-z0-9-]{10,72}\b", 5, _REVOKE),
    _k(
        "slack-webhook",
        "Webhook do Slack",
        "P2",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}",
        33,
        "Apagar o webhook no Slack e criar outro chamado só pelo servidor",
    ),
    _k(
        "sendgrid",
        "Chave da SendGrid",
        "P1",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        3,
        _REVOKE,
    ),
    _k(
        "openai",
        "Chave da OpenAI",
        "P1",
        r"\bsk-[A-Za-z0-9_-]{0,80}T3BlbkFJ[A-Za-z0-9_-]{20,80}\b",
        3,
        _REVOKE,
    ),
    _k(
        "anthropic",
        "Chave da Anthropic",
        "P1",
        r"\bsk-ant-(?:api|admin)\d\d-[A-Za-z0-9_-]{80,120}",
        7,
        _REVOKE,
    ),
    _k(
        "azure-storage",
        "Chave de conta de armazenamento Azure",
        "P1",
        r"AccountKey=[A-Za-z0-9+/]{86}==",
        11,
        "Rodar a chave da conta de armazenamento e usar SAS de curta duração",
    ),
    _k(
        "aws-chave-acesso",
        "Identificador de chave de acesso AWS",
        "P2",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        4,
        "Desativar a chave no IAM e confirmar no CloudTrail se foi usada",
    ),
    _k("twilio", "Chave da API da Twilio", "P2", r"\bSK[0-9a-f]{32}\b", 2, _REVOKE),
    _k("mailgun", "Chave da Mailgun", "P2", r"\bkey-[0-9a-z]{32}\b", 4, _REVOKE),
    _k(
        "telegram",
        "Token de bot do Telegram",
        "P2",
        r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b",
        0,
        "Revogar o token no BotFather e chamar o bot só a partir do servidor",
    ),
    _k(
        "google-api",
        "Chave de API da Google",
        "P4",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        4,
        "Confirmar que a chave tem restrição por site (referrer) e só as APIs necessárias",
    ),
)
BY_RULE = {k.rule: k for k in CATALOG}

# Valores de documentação e marcadores de posição, comuns em bibliotecas e exemplos.
_PLACEHOLDER = re.compile(r"EXAMPLE|example|xxxxxx|XXXXXX|000000|123456|abcdef", re.IGNORECASE)


_B64 = re.compile(r"[A-Za-z0-9+/=]+")


@dataclass(frozen=True, slots=True)
class SecretHit:
    rule: str
    fingerprint: str  # 16 hex do SHA-256 do valor: igual de scan para scan
    sample: str  # prefixo, dois últimos caracteres e comprimento


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def mask(kind: SecretKind, value: str) -> str:
    if kind.rule == "chave-privada":
        return value
    shown = value[: kind.prefix]
    return f"{shown}…{value[-2:]} ({len(value)} car.)"


def _plausible(value: str) -> bool:
    if _PLACEHOLDER.search(value):
        return False
    body = value[-20:]
    return len(set(body)) >= 8  # uma chave com pouca variedade de caracteres é um marcador


def find(text: str) -> Iterator[SecretHit]:
    """Segredos no texto, sem repetidos, até MAX_MATCHES."""
    text = text[:MAX_TEXT]
    seen: set[tuple[str, str]] = set()
    count = 0
    for kind in CATALOG:
        for match in kind.pattern.finditer(text):
            value = match.group(0)
            if kind.rule == "chave-privada":
                # O cabeçalho é igual em todas: a impressão usa o início do corpo.
                body = text[match.end() : match.end() + 256].split("-----", 1)[0]
                ident = "".join(_B64.findall(body))[:64] or value
            elif _plausible(value):
                ident = value
            else:
                continue
            key = (kind.rule, fingerprint(ident))
            if key in seen:
                continue
            seen.add(key)
            yield SecretHit(kind.rule, key[1], mask(kind, value))
            count += 1
            if count >= MAX_MATCHES:
                return


def secret_priority(rule: str, path: str, sample: str) -> tuple[str, tuple[str, ...]]:
    kind = BY_RULE[rule]
    return kind.tier, (
        f"{kind.name} no ficheiro público {path} ({sample}).",
        "Qualquer visitante a lê no browser; robôs recolhem estas chaves em minutos.",
        "O Perímetro não testou a chave: confirmar no fornecedor se está ativa.",
        f"Correção: {kind.fix}.",
    )


def sourcemap_priority(path: str, sources: int, has_code: bool) -> tuple[str, tuple[str, ...]]:
    if has_code:
        return "P3", (
            f"Source map público em {path}, com o código-fonte original de {sources} "
            "ficheiros (comentários, rotas internas, nomes de APIs).",
            "Correção: não publicar os .map em produção (ou servi-los só à equipa).",
        )
    return "P4", (
        f"Source map público em {path} ({sources} ficheiros, sem o código incluído).",
        "Correção: não publicar os .map em produção.",
    )
