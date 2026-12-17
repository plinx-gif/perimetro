"""Alvo do laboratório: HTTPS na 443 com exposições plantadas de propósito.

Serve ``www/`` (inclui ``/.git/config``) para que o nuclei tenha um achado
determinístico. Não contém segredos: o certificado é gerado no arranque, em memória
temporária, e o conteúdo é público neste repositório.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path

WWW = Path(__file__).resolve().parent / "www"


# LAB_GIT_EXPOSTO=0 simula o cliente a corrigir a exposição (teste das diferenças
# entre scans): /.git/ passa a dar 404.
GIT_EXPOSED = os.environ.get("LAB_GIT_EXPOSTO", "1") != "0"


# Segredo e source map plantados (ADR 0035). A chave é montada aqui, em memória: não
# existe inteira no repositório (o gitleaks analisa todo o histórico) e não é válida.
LAB_KEY = "sk_" + "live_" + "lab" + "Q7fP2xK9mR4tV8wZ3nB6cJ1d"
APP_JS = b'window.lab = {pay: "' + LAB_KEY.encode() + b'"};\n//# sourceMappingURL=app.js.map\n'
APP_MAP = json.dumps(
    {
        "version": 3,
        "file": "app.js",
        "sources": ["src/pay.ts"],
        "sourcesContent": [f'export const PAY_KEY = "{LAB_KEY}";\n'],
        "mappings": "AAAA",
    }
).encode()
GENERATED = {
    "/assets/app.js": (APP_JS, "text/javascript"),
    "/assets/app.js.map": (APP_MAP, "application/json"),
}


class Handler(http.server.SimpleHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""
    timeout = 10  # um cliente lento não prende a thread para sempre

    def do_GET(self) -> None:
        generated = GENERATED.get(self.path.split("?", 1)[0])
        if generated is None:
            super().do_GET()
            return
        body, ctype = generated
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_head(self) -> object:
        if not GIT_EXPOSED and self.path.split("?", 1)[0].startswith("/.git"):
            self.send_error(404)
            return None
        return super().send_head()


class TlsServer(http.server.ThreadingHTTPServer):
    """O handshake TLS acontece na thread de cada pedido, não no accept(): um handshake
    lento ou abortado (o nmap -sV faz muitos) não bloqueia o servidor inteiro."""

    daemon_threads = True
    request_queue_size = 128
    # Duplo: IPv4 e IPv6 no mesmo socket (alvo.example.com e alvo6.example.com).
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def __init__(self, address: tuple[str, int], handler: object, ctx: ssl.SSLContext) -> None:
        super().__init__(address, handler)  # type: ignore[arg-type]
        self.ctx = ctx

    def finish_request(self, request: object, client_address: object) -> None:
        sock = request  # socket TCP aceite
        sock.settimeout(10)  # type: ignore[attr-defined]
        try:
            tls = self.ctx.wrap_socket(sock, server_side=True)  # type: ignore[arg-type]
        except (OSError, ValueError):
            return
        super().finish_request(tls, client_address)  # type: ignore[arg-type]

    def log_message(self, format: str, *args: object) -> None:
        print(f"lab-target {self.address_string()} {format % args}", flush=True)


def main() -> None:
    work = Path(tempfile.mkdtemp())
    cert, key = work / "cert.pem", work / "key.pem"
    subprocess.run(  # noqa: S603 - argumentos fixos
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=alvo.example.com",
            "-addext",
            "subjectAltName=DNS:alvo.example.com,DNS:alvo6.example.com",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    handler = functools.partial(Handler, directory=str(WWW))
    try:
        server = TlsServer(("::", 443), handler, ctx)
    except OSError:  # anfitrião sem IPv6: o lab continua a servir em IPv4
        TlsServer.address_family = socket.AF_INET
        server = TlsServer(("0.0.0.0", 443), handler, ctx)  # noqa: S104
    print("alvo do laboratório pronto em 443", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
