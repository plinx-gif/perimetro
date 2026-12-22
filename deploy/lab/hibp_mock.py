"""Simulador da API v3 do Have I Been Pwned (só no laboratório; nunca em produção).

A pesquisa por domínio do HIBP exige uma chave paga e um domínio verificado lá. Este
simulador responde com o mesmo formato, para provar ponta a ponta o serviço intel
(ADR 0040) sem pagar nem depender da Internet:

  GET /api/v3/breaches                    catálogo público (sem chave)
  GET /api/v3/breacheddomain/{domínio}    contas do domínio (cabeçalho hibp-api-key)

O comportamento muda com o ficheiro $HIBP_DIR/modo, escrito pelo teste:
  normal  respostas válidas (example.com tem contas em fugas; o resto dá 404)
  429     limite de pedidos (Retry-After)
  grande  resposta acima do teto do Perímetro (16 MiB)
  lixo    JSON partido
A chave esperada está em $HIBP_DIR/chave; sem ela ou errada: 401. Cada pedido fica no
stdout (caminho, se trouxe a chave e o estado), para o teste ver quem foi consultado.
"""

from __future__ import annotations

import http.server
import json
import os
import ssl
from pathlib import Path

STATE = Path(os.environ.get("HIBP_DIR", "/etc/lab/hibp"))
TLS = Path(os.environ.get("HIBP_TLS", "/etc/lab/tls"))
CATALOG = [
    {
        "Name": "LabFuga2026",
        "Title": "Fuga de laboratório 2026",
        "BreachDate": "2026-10-01",
        "DataClasses": ["Email addresses", "Passwords"],
    },
    {
        "Name": "LabAntiga",
        "Title": "Fuga antiga\x07 <script>alert(1)</script>",
        "BreachDate": "2019-03-01",
        "DataClasses": ["Email addresses"],
    },
]
DOMAINS = {
    "example.com": {
        "ceo": ["LabFuga2026"],
        "rh": ["LabFuga2026", "LabAntiga"],
        "antigo": ["LabAntiga"],
    }
}


def _read(name: str, default: str = "") -> str:
    try:
        return (STATE / name).read_text().strip()
    except OSError:
        return default


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "hibp-lab"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:  # stdout próprio, abaixo
        return

    def _send(self, status: int, body: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        mode = _read("modo", "normal")
        key = self.headers.get("hibp-api-key")
        status = 200
        if self.path == "/api/v3/breaches":
            body = json.dumps(CATALOG).encode()
        elif self.path.startswith("/api/v3/breacheddomain/"):
            domain = self.path.rsplit("/", 1)[1]
            expected = _read("chave")
            if not expected or key != expected:
                status, body = 401, b'{"statusCode":401}'
            elif mode == "429":
                status, body = 429, b'{"statusCode":429}'
            elif mode == "grande":
                body = b'{"x": "' + b"a" * (17 * 1024 * 1024) + b'"}'
            elif mode == "lixo":
                body = b'{"ceo": ["LabFuga2026"'
            elif domain in DOMAINS:
                body = json.dumps(DOMAINS[domain]).encode()
            else:
                status, body = 404, b""
        else:
            status, body = 404, b""
        print(
            f"HIBP {self.path} chave={'sim' if key else 'nao'} modo={mode} -> {status}", flush=True
        )
        self._send(status, body, {"Retry-After": "2"} if status == 429 else None)


def main() -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(TLS / "hibp.crt", TLS / "hibp.key")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)  # noqa: S104 - lab
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("simulador do HIBP pronto", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
