"""Envio de alertas: webhook assinado (HMAC-SHA256) e email (SMTP com STARTTLS).

O webhook vai para o IP já validado por ``guard.resolve_pinned``, com o nome só no SNI
e no Host, sem proxies do ambiente, sem redirecionamentos e lendo no máximo 4 KB da
resposta (que é descartada). Sucesso é só 2xx.

Assinatura: ``X-Perimetro-Assinatura: t=<unix>,v1=<hex>`` com
HMAC-SHA256(segredo, "<t>.<corpo>"). O recetor deve recusar ``t`` com mais de 5 minutos
(proteção contra repetição) e comparar em tempo constante.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import smtplib
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import httpx

from perimetro.notifier.guard import Destination

MAX_RESPONSE = 4096
USER_AGENT = "Perimetro-Alertas/1"
# Validação por partes, sem quantificadores aninhados (sem ReDoS).
_LOCAL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}")
_LABEL_RE = re.compile(r"[A-Za-z0-9-]{1,63}")
_TLD_RE = re.compile(r"[A-Za-z]{2,63}")


class SendError(Exception):
    """Falha de envio (texto seguro para guardar em last_error)."""


def signature(secret: bytes, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret, str(timestamp).encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def send_webhook(  # noqa: PLR0913
    dest: Destination,
    ip: str,
    body: bytes,
    secret: bytes,
    *,
    tls: ssl.SSLContext,
    timeout: float = 5.0,
    now: float | None = None,
    transport: httpx.BaseTransport | None = None,
) -> int:
    host = f"[{ip}]" if ":" in ip else ip
    headers = {
        "Host": dest.hostname,
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-Perimetro-Assinatura": signature(secret, int(now or time.time()), body),
    }
    try:
        with (
            httpx.Client(
                verify=tls,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(timeout),
                transport=transport,
            ) as client,
            client.stream(
                "POST",
                f"https://{host}:443{dest.path_and_query}",
                content=body,
                headers=headers,
                extensions={"sni_hostname": dest.hostname},
            ) as response,
        ):
            read = 0
            for chunk in response.iter_bytes():
                read += len(chunk)
                if read >= MAX_RESPONSE:
                    break
            status = response.status_code
    except httpx.HTTPError as exc:
        raise SendError(f"erro de ligação: {type(exc).__name__}") from None
    if not 200 <= status < 300:
        raise SendError(f"o recetor respondeu {status}")
    return status


def valid_email(address: str) -> bool:
    """Um único endereço simples: local@dominio.tld, sem espaços, CR/LF, aspas, IP
    literais nem nomes sem ponto. Fecha a porta à injeção de cabeçalhos SMTP."""
    local, at, domain = address.partition("@")
    if not at or "@" in domain or len(domain) > 253 or ".." in address:
        return False
    if not _LOCAL_RE.fullmatch(local) or local.startswith(".") or local.endswith("."):
        return False
    *labels, tld = domain.split(".")
    return (
        bool(labels)
        and all(_LABEL_RE.fullmatch(label) for label in labels)
        and bool(_TLD_RE.fullmatch(tld))
    )


@dataclass(frozen=True, slots=True)
class SmtpConfig:
    host: str
    port: int
    sender: str
    username: str | None = None
    password: str | None = None
    starttls: bool = True  # só o laboratório o desliga


def send_email(  # noqa: PLR0913
    cfg: SmtpConfig,
    to: str,
    subject: str,
    text: str,
    *,
    tls: ssl.SSLContext,
    timeout: float = 10.0,
) -> None:
    if not valid_email(to) or not valid_email(cfg.sender):
        raise SendError("endereço de email inválido")
    msg = EmailMessage()
    msg["From"] = cfg.sender
    msg["To"] = to
    # O assunto inclui nomes vindos de dados: sem controlos não há injeção de cabeçalhos.
    msg["Subject"] = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in subject)[:200]
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=cfg.sender.split("@", 1)[1])
    msg.set_content(text, subtype="plain", charset="utf-8")
    try:
        with smtplib.SMTP(cfg.host, cfg.port, timeout=timeout) as smtp:
            if cfg.starttls:
                smtp.starttls(context=tls)
            if cfg.username and cfg.password:
                smtp.login(cfg.username, cfg.password)
            smtp.send_message(msg, from_addr=cfg.sender, to_addrs=[to])
    except (smtplib.SMTPException, OSError) as exc:
        raise SendError(f"erro SMTP: {type(exc).__name__}") from None
