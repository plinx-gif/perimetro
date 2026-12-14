"""Normalização e validação de nomes de domínio usados como alvo.

Regras (ver especificação, secção "Revisão red team", vetor 1):

* Só hostnames DNS: sem esquema, porta, caminho, userinfo, wildcard ou IP literal.
* Normalização IDNA/UTS-46 para a forma ASCII (A-label), em minúsculas e sem ponto final.
* O domínio verificado tem de ter um sufixo público conhecido (Public Suffix List) e não
  pode ser ele próprio um sufixo público (por exemplo ``gov.pt`` ou ``github.io``).
  TLD desconhecidos (``.local``, ``.internal``, ``.lan``) são recusados.
* Verificar ``a.exemplo.pt`` só autoriza essa subárvore, nunca o domínio pai.
"""

from __future__ import annotations

import re
from functools import lru_cache

import idna
from publicsuffixlist import PublicSuffixList

from perimetro.core.errors import InvalidDomainError

MAX_INPUT_LENGTH = 1024
MAX_DOMAIN_LENGTH = 253
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_FORBIDDEN_CHARS = frozenset("/\\:@?#%*[] \t\r\n\x00")


@lru_cache(maxsize=1)
def _psl() -> PublicSuffixList:
    # accept_unknown=False: um TLD fora da PSL não tem domínio registável.
    return PublicSuffixList(accept_unknown=False)


def normalize_hostname(raw: object) -> str:
    """Devolve o hostname na forma ASCII canónica ou levanta InvalidDomainError.

    Não verifica a Public Suffix List; para isso use :func:`normalize_registrable_scope`.
    """
    if not isinstance(raw, str):
        raise InvalidDomainError("o domínio tem de ser texto")
    if len(raw) > MAX_INPUT_LENGTH:
        raise InvalidDomainError("domínio demasiado longo")
    value = raw.strip()
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise InvalidDomainError("domínio vazio")
    if any(ch in _FORBIDDEN_CHARS for ch in value):
        raise InvalidDomainError("o domínio contém caracteres não permitidos")
    try:
        ascii_name = idna.encode(value, uts46=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise InvalidDomainError(f"nome IDNA inválido: {exc}") from exc
    if len(ascii_name) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError("domínio excede 253 caracteres")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise InvalidDomainError("é necessário um domínio com pelo menos dois rótulos")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise InvalidDomainError(f"rótulo inválido: {label!r}")
    if labels[-1].isdigit():
        # Impede que um IPv4 literal (1.2.3.4) passe como hostname.
        raise InvalidDomainError("IP literais não são domínios")
    return ascii_name


def normalize_registrable_scope(raw: object) -> str:
    """Valida um domínio que um cliente quer verificar como âmbito.

    Recusa sufixos públicos e TLD desconhecidos; aceita o domínio registável ou
    qualquer subdomínio dele.
    """
    name = normalize_hostname(raw)
    psl = _psl()
    if psl.is_public(name):
        raise InvalidDomainError("não é possível verificar um sufixo público")
    if psl.privatesuffix(name) is None:
        raise InvalidDomainError("TLD desconhecido ou domínio não registável")
    return name


def is_within_scope(candidate: str, verified_scope: str) -> bool:
    """True se ``candidate`` é o próprio âmbito verificado ou um subdomínio dele.

    Ambos os argumentos têm de estar normalizados. A comparação por sufixo com ponto
    impede que ``mauexemplo.pt`` passe como subdomínio de ``exemplo.pt``.
    """
    return candidate == verified_scope or candidate.endswith("." + verified_scope)
