"""Descarga dos feeds KEV e EPSS (ADR 0033).

Os URL vêm da configuração do operador, não dos clientes, mas o pedido é tratado com as
mesmas regras dos webhooks (ADR 0018): só ``https`` na 443, nome DNS resolvido uma vez,
todos os endereços públicos, ligação presa a esse IP (o nome vai só no SNI e no Host),
sem redirecionamentos, sem proxy do ambiente e com um teto de bytes lidos. Um DNS
envenenado não leva o serviço para a rede interna.

A integridade do conteúdo é verificada depois, pelos validadores de ``feeds.py``
(esquema estrito, contagem coerente e recusa de quedas anómalas).
"""

from __future__ import annotations

import ssl
from collections.abc import Mapping

import httpx

from perimetro.core.errors import FeedValidationError
from perimetro.intel.feeds import MAX_FEED_BYTES
from perimetro.notifier.guard import (
    IPNetwork,
    Resolve,
    UnsafeDestinationError,
    resolve_pinned,
    system_resolve,
    validate_webhook_url,
)

USER_AGENT = "perimetro-intel/1"
TIMEOUT = 30.0


def fetch(  # noqa: PLR0913
    url: str,
    *,
    tls: ssl.SSLContext,
    resolve: Resolve = system_resolve,
    limit: int = MAX_FEED_BYTES,
    lab_networks: tuple[IPNetwork, ...] = (),
    transport: httpx.BaseTransport | None = None,
    headers: Mapping[str, str] | None = None,
    missing_ok: bool = False,
) -> bytes:
    """Descarrega ``url``. ``headers`` junta cabeçalhos (por exemplo a chave de uma API;
    nunca entram nas mensagens de erro). Com ``missing_ok``, um 404 é "sem dados"."""
    try:
        dest = validate_webhook_url(url, lab=bool(lab_networks))
        ip = resolve_pinned(dest.hostname, resolve=resolve, allowed_networks=lab_networks)
    except UnsafeDestinationError as exc:
        raise FeedValidationError(f"origem do feed recusada: {exc}") from None
    host = f"[{ip}]" if ":" in ip else ip
    body = bytearray()
    try:
        with (
            httpx.Client(
                verify=tls,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(TIMEOUT),
                transport=transport,
            ) as client,
            client.stream(
                "GET",
                f"https://{host}:443{dest.path_and_query}",
                # Sem compressão negociada: o teto aplica-se aos bytes reais (o EPSS
                # já vem em .gz e é descomprimido com limite em feeds.gunzip_limited).
                headers={
                    **(headers or {}),
                    "Host": dest.hostname,
                    "User-Agent": USER_AGENT,
                    "Accept-Encoding": "identity",
                },
                extensions={"sni_hostname": dest.hostname},
            ) as response,
        ):
            if missing_ok and response.status_code == 404:
                return b""
            if response.status_code != 200:
                raise FeedValidationError(f"a origem do feed respondeu {response.status_code}")
            for chunk in response.iter_raw():
                body += chunk
                if len(body) > limit:
                    raise FeedValidationError("feed acima do limite de tamanho")
    except httpx.HTTPError as exc:
        raise FeedValidationError(f"erro ao descarregar o feed: {type(exc).__name__}") from None
    return bytes(body)
