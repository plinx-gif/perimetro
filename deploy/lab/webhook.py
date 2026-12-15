"""Recetor de webhooks do laboratório (só para o teste ponta a ponta; nunca em produção).

Aceita POST em HTTPS com o certificado da CA de teste e escreve cada pedido numa linha
JSON no stdout (cabeçalho de assinatura e corpo em base64). O teste lê os registos do
contentor e confirma a assinatura com o segredo que a API devolveu.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import ssl
import sys

MAX_BODY = 256 * 1024
TLS_DIR = os.environ.get("LAB_TLS_DIR", "/etc/lab/tls")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "recetor-lab"
    sys_version = ""

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        record = {
            "caminho": self.path,
            "host": self.headers.get("Host"),
            "assinatura": self.headers.get("X-Perimetro-Assinatura"),
            "tipo": self.headers.get("Content-Type"),
            "corpo_b64": base64.b64encode(body).decode(),
        }
        print("WEBHOOK " + json.dumps(record), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write("recetor: " + (fmt % args) + "\n")


def main() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(f"{TLS_DIR}/webhook.crt", f"{TLS_DIR}/webhook.key")
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)  # noqa: S104
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("recetor de webhooks pronto", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
