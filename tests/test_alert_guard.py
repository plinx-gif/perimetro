"""Alertas sem rede: selagem do segredo, proteção SSRF, assinatura e email."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any, ClassVar

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from perimetro.core.crypto import CryptoError
from perimetro.core.sealed import open_sealed, seal
from perimetro.notifier.guard import (
    Destination,
    UnsafeDestinationError,
    is_public,
    resolve_pinned,
    validate_webhook_url,
)
from perimetro.notifier.send import (
    SendError,
    SmtpConfig,
    send_email,
    send_webhook,
    signature,
    valid_email,
)

# --- Selagem ------------------------------------------------------------------------


def test_sealed_roundtrip_and_binding() -> None:
    key = X25519PrivateKey.generate()
    blob = seal(key.public_key(), b"canal-1", b"segredo")
    assert open_sealed(key, b"canal-1", blob) == b"segredo"
    assert b"segredo" not in blob
    assert seal(key.public_key(), b"canal-1", b"segredo") != blob  # efémera nova
    with pytest.raises(CryptoError):
        open_sealed(key, b"canal-2", blob)  # copiado para outro canal
    with pytest.raises(CryptoError):
        open_sealed(X25519PrivateKey.generate(), b"canal-1", blob)
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(CryptoError):
        open_sealed(key, b"canal-1", bytes(tampered))
    with pytest.raises(CryptoError):
        open_sealed(key, b"canal-1", blob[:20])


# --- Validação do URL ---------------------------------------------------------------


def test_good_webhook_url() -> None:
    d = validate_webhook_url("https://Hooks.Exemplo.pt/servicos/T0/abc?x=1")
    assert d == Destination("hooks.exemplo.pt", "/servicos/T0/abc?x=1")
    assert validate_webhook_url("https://hooks.exemplo.pt:443").path_and_query == "/"


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.exemplo.pt/x",
        "ftp://hooks.exemplo.pt/x",
        "https://hooks.exemplo.pt:8443/x",
        "https://hooks.exemplo.pt:0/x",
        "https://hooks.exemplo.pt:99999/x",
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/x",
        "https://[::ffff:10.0.0.1]/x",
        "https://user:pw@hooks.exemplo.pt/x",
        "https://hooks.exemplo.pt@evil.pt/x",
        "https://hooks.exemplo.pt/x#frag",
        "https://localhost/x",
        "https://db.internal/x",
        "https://router.local/x",
        "https://nas.home.arpa/x",
        "https://postgres/x",
        "https://2130706433/x",
        "https://hooks.exemplo.pt/a b",
        "https://hooks.exemplo.pt/\r\nHost: evil",
        "https://hooks.exemplo.pt/<script>",
        "https://" + "a" * 600 + ".pt/",
        "//hooks.exemplo.pt/x",
        "",
    ],
)
def test_bad_webhook_urls_are_refused(url: str) -> None:
    with pytest.raises(UnsafeDestinationError):
        validate_webhook_url(url)


def test_lab_names_only_in_lab_mode() -> None:
    with pytest.raises(UnsafeDestinationError):
        validate_webhook_url("https://recetor.lab.invalid/x")
    assert validate_webhook_url("https://recetor.lab.invalid/x", lab=True).hostname == (
        "recetor.lab.invalid"
    )
    with pytest.raises(UnsafeDestinationError):
        validate_webhook_url("https://localhost/x", lab=True)  # nunca


# --- Resolução e IP fixado ----------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.31.253.10",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "2002:7f00:1::",  # 6to4 de 127.0.0.1
        "64:ff9b::7f00:1",  # NAT64 de 127.0.0.1
        "2001::1",  # Teredo
    ],
)
def test_non_public_addresses_are_refused(ip: str) -> None:
    assert not is_public(ipaddress.ip_address(ip))
    with pytest.raises(UnsafeDestinationError):
        resolve_pinned("hooks.exemplo.pt", resolve=lambda _n: [ip])


def test_public_address_is_pinned() -> None:
    assert resolve_pinned("hooks.exemplo.pt", resolve=lambda _n: ["81.92.200.10"]) == (
        "81.92.200.10"
    )
    assert is_public(ipaddress.ip_address("2a00:1450:4003:80e::200e"))


def test_any_private_answer_refuses_the_whole_name() -> None:
    with pytest.raises(UnsafeDestinationError):
        resolve_pinned("hooks.exemplo.pt", resolve=lambda _n: ["81.92.200.10", "10.0.0.5"])


def test_dns_failures_and_garbage_are_refused() -> None:
    def boom(_n: str) -> list[str]:
        raise OSError("NXDOMAIN")

    for resolve in (boom, lambda _n: [], lambda _n: ["não-é-ip"]):
        with pytest.raises(UnsafeDestinationError):
            resolve_pinned("hooks.exemplo.pt", resolve=resolve)


def test_resolver_is_called_once() -> None:
    calls: list[str] = []

    def resolve(name: str) -> list[str]:
        calls.append(name)
        return ["81.92.200.10"]

    resolve_pinned("hooks.exemplo.pt", resolve=resolve)
    assert calls == ["hooks.exemplo.pt"]


def test_lab_network_is_explicit() -> None:
    lab = (ipaddress.ip_network("172.31.249.0/24"),)
    assert resolve_pinned(
        "r.lab.invalid", resolve=lambda _n: ["172.31.249.50"], allowed_networks=lab
    )
    with pytest.raises(UnsafeDestinationError):
        resolve_pinned("r.lab.invalid", resolve=lambda _n: ["172.31.253.10"], allowed_networks=lab)


# --- Envio do webhook ---------------------------------------------------------------

DEST = Destination("hooks.exemplo.pt", "/recetor?x=1")
SECRET = b"segredo-do-canal"
TLS = ssl.create_default_context()


def _transport(
    status: int = 204, body: bytes = b"", headers: dict[str, str] | None = None
) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, content=body, headers=headers or {})

    return httpx.MockTransport(handler), seen


def test_webhook_goes_to_the_pinned_ip_with_name_only_in_sni_and_host() -> None:
    transport, seen = _transport()
    body = json.dumps({"novos": 1}).encode()
    assert (
        send_webhook(
            DEST, "81.92.200.10", body, SECRET, tls=TLS, now=1_700_000_000, transport=transport
        )
        == 204
    )
    (req,) = seen
    assert str(req.url) == "https://81.92.200.10/recetor?x=1"
    assert req.headers["host"] == "hooks.exemplo.pt"
    assert req.extensions["sni_hostname"] == "hooks.exemplo.pt"
    assert req.method == "POST" and req.content == body
    sig = req.headers["x-perimetro-assinatura"]
    expected = hmac.new(SECRET, b"1700000000." + body, hashlib.sha256).hexdigest()
    assert sig == f"t=1700000000,v1={expected}" == signature(SECRET, 1_700_000_000, body)


def test_ipv6_pinned_address_is_bracketed() -> None:
    transport, seen = _transport()
    send_webhook(DEST, "2a00:1450::1", b"{}", SECRET, tls=TLS, transport=transport)
    assert seen[0].url.host == "2a00:1450::1"


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed(status: int) -> None:
    transport, seen = _transport(status, headers={"Location": "https://169.254.169.254/"})
    with pytest.raises(SendError, match=str(status)):
        send_webhook(DEST, "81.92.200.10", b"{}", SECRET, tls=TLS, transport=transport)
    assert len(seen) == 1


def test_server_errors_fail_and_large_responses_are_not_read_whole() -> None:
    transport, _ = _transport(500)
    with pytest.raises(SendError):
        send_webhook(DEST, "81.92.200.10", b"{}", SECRET, tls=TLS, transport=transport)
    big, _ = _transport(200, body=b"x" * 10_000_000)
    assert send_webhook(DEST, "81.92.200.10", b"{}", SECRET, tls=TLS, transport=big) == 200


def test_connection_errors_become_send_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("lento", request=request)

    with pytest.raises(SendError, match="ConnectTimeout"):
        send_webhook(
            DEST, "81.92.200.10", b"{}", SECRET, tls=TLS, transport=httpx.MockTransport(handler)
        )


# --- Email --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "ok"),
    [
        ("seguranca@exemplo.pt", True),
        ("a.b+alertas@sub.exemplo.pt", True),
        ("a@b.pt\r\nBcc: vitima@x.pt", False),
        ("a@b.pt\nBcc: x@y.pt", False),
        ("a..b@exemplo.pt", False),
        ("sem-arroba.pt", False),
        ("a@localhost", False),
        ("a@[127.0.0.1]", False),
        ("<a@b.pt>", False),
        ("a@b.pt,c@d.pt", False),
        ("a" * 65 + "@b.pt", False),
        (".a@b.pt", False),
        ("a.@b.pt", False),
        ("a@b@c.pt", False),
        ("a@.b.pt", False),
        ("a@b.pt.", False),
        ("a@b.p1", False),
        ("a@" + "b" * 64 + ".pt", False),
        ("a@" + ("b" * 60 + ".") * 5 + "pt", False),
        ("a@b_c.pt", False),
        ("", False),
    ],
)
def test_email_addresses(address: str, ok: bool) -> None:
    assert valid_email(address) is ok


class FakeSmtp:
    instances: ClassVar[list[FakeSmtp]] = []

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host, self.port = host, port
        self.calls: list[str] = []
        self.sent: list[tuple[EmailMessage, str, list[str]]] = []
        FakeSmtp.instances.append(self)

    def __enter__(self) -> FakeSmtp:
        return self

    def __exit__(self, *exc: object) -> None:
        self.calls.append("quit")

    def starttls(self, context: ssl.SSLContext) -> None:
        self.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}")

    def send_message(self, msg: EmailMessage, from_addr: str, to_addrs: list[str]) -> None:
        self.calls.append("send")
        self.sent.append((msg, from_addr, to_addrs))


def test_email_uses_starttls_before_login_and_has_one_recipient(monkeypatch: Any) -> None:
    FakeSmtp.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    cfg = SmtpConfig("smtp.exemplo.pt", 587, "perimetro@exemplo.pt", "u", "p")
    send_email(cfg, "seguranca@exemplo.pt", "Assunto\r\nBcc: x@y.pt", "Olá", tls=TLS)
    (smtp,) = FakeSmtp.instances
    assert smtp.calls == ["starttls", "login:u", "send", "quit"]
    msg, sender, to = smtp.sent[0]
    assert to == ["seguranca@exemplo.pt"] and sender == "perimetro@exemplo.pt"
    assert msg["Bcc"] is None
    assert str(msg["Subject"]) == "Assunto  Bcc: x@y.pt"
    assert "\nBcc:" not in msg.as_string()


def test_email_refuses_bad_recipient_before_connecting(monkeypatch: Any) -> None:
    FakeSmtp.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    cfg = SmtpConfig("smtp.exemplo.pt", 587, "perimetro@exemplo.pt")
    with pytest.raises(SendError):
        send_email(cfg, "a@b.pt\r\nBcc: x@y.pt", "s", "t", tls=TLS)
    assert FakeSmtp.instances == []
