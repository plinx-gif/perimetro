"""Exceções do núcleo. Todas herdam de PerimetroError para tratamento uniforme."""


class PerimetroError(Exception):
    """Base de todas as exceções do Perímetro."""


class InvalidDomainError(PerimetroError):
    """O valor recebido não é um nome de domínio aceitável como alvo."""


class InvalidTargetError(PerimetroError):
    """Um alvo (IP ou hostname) não pode ser usado num comando de scan."""


class ManifestError(PerimetroError):
    """Plano de execução inválido, expirado, repetido ou com assinatura errada."""


class FeedValidationError(PerimetroError):
    """Um feed de threat intelligence falhou a validação de esquema ou de sanidade."""


class ScanOutputError(PerimetroError):
    """A saída de um scanner é inválida, demasiado grande ou mal formada."""
