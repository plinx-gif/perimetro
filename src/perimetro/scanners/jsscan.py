"""jsscan: segredos e source maps no código que o próprio site serve (ADR 0035).

Corre no worker de vulnerabilidades como qualquer outra ferramenta: argv fixo, ambiente
vazio, processo próprio com timeout e teto de saída (``scanners/runner.py``).

O que faz, só no nome e IP do plano:

1. pede a página inicial (HTTPS 443; se não houver, HTTP 80), ligado ao IP validado
   com Host e SNI do nome, como o nuclei (sem DNS, sem proxy do ambiente);
2. segue até 3 redirecionamentos, só para o mesmo nome e porta;
3. lê os ``<script src>`` do mesmo nome e porta (nunca de terceiros: um CDN ou outro
   domínio não estão no plano e o nftables recusa-os);
4. procura segredos (``scanners/secrets.py``) na página, nos scripts e nos source maps;
5. procura source maps públicos: o comentário ``sourceMappingURL``, os cabeçalhos
   ``SourceMap``/``X-SourceMap`` e ``<script>.map``.

Tetos: 40 pedidos, 3 MB por resposta, 30 MB no total, 10 s por pedido. Sem cookies,
sem formulários, sem parâmetros: só GET a ficheiros que o site já publica.

Saída (stdout, JSON Lines): ``segredo``, ``sourcemap`` e ``resumo``. Nunca o valor de
um segredo.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from perimetro.scanners.secrets import find

MAX_REQUESTS = 40
MAX_BODY = 3 * 1024 * 1024
MAX_TOTAL = 30 * 1024 * 1024
MAX_SCRIPTS = 25
MAX_REDIRECTS = 3
TIMEOUT = 10.0
PAUSE = 0.2  # entre pedidos: um site pequeno não sente o scan
USER_AGENT = "Perimetro-EASM (+jsscan)"

_SCRIPT_SRC = re.compile(r"<script\b[^>]{0,512}?\bsrc\s*=\s*[\"']?([^\"'\s>]{1,512})", re.I)
_MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*([^\s'\"*]{1,512})")
_SAFE_PATH = re.compile(r"^/[\x21-\x7e]{0,255}$")


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


Fetch = Callable[[str], Response | None]


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS para o IP do plano, com o nome no Host e no SNI."""

    def __init__(self, host: str, ip: str, port: int, context: ssl.SSLContext) -> None:
        super().__init__(host, port, context=context, timeout=TIMEOUT)
        self._ip = ip
        self._ctx = context

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int) -> None:
        super().__init__(host, port, timeout=TIMEOUT)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def _tls_context() -> ssl.SSLContext:
    # Como o nuclei e o httpx: o certificado é avaliado à parte (ADR 0017); aqui só
    # interessa o conteúdo. Sem verificação para não perder sites com certificado errado.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


@dataclass
class Budget:
    requests: int = 0
    total: int = 0

    def take(self) -> bool:
        if self.requests >= MAX_REQUESTS or self.total >= MAX_TOTAL:
            return False
        self.requests += 1
        return True


def make_fetch(hostname: str, ip: str, port: int, scheme: str, budget: Budget) -> Fetch:
    ctx = _tls_context() if scheme == "https" else None

    def fetch(path: str) -> Response | None:
        if not budget.take():
            return None
        if budget.requests > 1:
            time.sleep(PAUSE)
        conn: http.client.HTTPConnection = (
            _PinnedHTTPS(hostname, ip, port, ctx) if ctx else _PinnedHTTP(hostname, ip, port)
        )
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read(MAX_BODY)
            budget.total += len(body)
            headers = {k.lower(): v[:1024] for k, v in resp.getheaders()[:64]}
            return Response(resp.status, headers, body)
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            conn.close()

    return fetch


def same_origin_path(base: str, ref: str, hostname: str, port: int, scheme: str) -> str | None:
    """Caminho (com query) se ``ref`` apontar para o mesmo nome, porta e esquema."""
    if ref.startswith("data:"):
        return None
    url = urljoin(base, ref)
    try:
        parts = urlsplit(url)
        ref_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    if parts.scheme != scheme or (parts.hostname or "").lower() != hostname or ref_port != port:
        return None
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return path if _SAFE_PATH.match(path) else None


@dataclass
class Scan:
    hostname: str
    port: int
    scheme: str
    fetch: Fetch
    out: list[dict[str, object]] = field(default_factory=list)
    scripts: int = 0
    _secrets: set[tuple[str, str]] = field(default_factory=set)
    _maps: set[str] = field(default_factory=set)

    @property
    def base(self) -> str:
        default = 443 if self.scheme == "https" else 80
        netloc = self.hostname if self.port == default else f"{self.hostname}:{self.port}"
        return f"{self.scheme}://{netloc}"

    def _path(self, current: str, ref: str) -> str | None:
        return same_origin_path(self.base + current, ref, self.hostname, self.port, self.scheme)

    def secrets(self, path: str, body: bytes) -> None:
        for hit in find(body.decode("utf-8", "replace")):
            if (hit.rule, hit.fingerprint) in self._secrets:
                continue
            self._secrets.add((hit.rule, hit.fingerprint))
            self.out.append(
                {
                    "tipo": "segredo",
                    "porta": self.port,
                    "url": path,
                    "regra": hit.rule,
                    "impressao": hit.fingerprint,
                    "amostra": hit.sample,
                }
            )

    def home(self) -> tuple[str, Response] | None:
        path = "/"
        for _ in range(MAX_REDIRECTS + 1):
            resp = self.fetch(path)
            if resp is None:
                return None
            if resp.status in {301, 302, 303, 307, 308}:
                nxt = self._path(path, resp.headers.get("location", ""))
                if nxt is None:
                    return None
                path = nxt
                continue
            return path, resp
        return None

    def source_map(self, path: str) -> None:
        if path in self._maps or len(self._maps) >= MAX_SCRIPTS:
            return
        self._maps.add(path)
        resp = self.fetch(path)
        if resp is None or resp.status != 200:
            return
        try:
            data = json.loads(resp.body)
        except (ValueError, RecursionError):
            return
        if not isinstance(data, dict) or "mappings" not in data:
            return
        sources = data.get("sources")
        raw_content = data.get("sourcesContent")
        content = raw_content if isinstance(raw_content, list) else []
        has_code = any(isinstance(c, str) and c for c in content)
        self.out.append(
            {
                "tipo": "sourcemap",
                "porta": self.port,
                "url": path,
                "fontes": len(sources) if isinstance(sources, list) else 0,
                "codigo": has_code,
            }
        )
        if has_code:
            self.secrets(path, "\n".join(c for c in content if isinstance(c, str)).encode())

    def script(self, path: str) -> None:
        resp = self.fetch(path)
        if resp is None or resp.status != 200:
            return
        self.scripts += 1
        self.secrets(path, resp.body)
        refs = [resp.headers.get("sourcemap"), resp.headers.get("x-sourcemap")]
        tail = resp.body[-2048:].decode("utf-8", "replace")
        refs += _MAP_COMMENT.findall(tail)
        found = False
        for ref in refs:
            if ref:
                map_path = self._path(path, ref)
                if map_path is not None:
                    found = True
                    self.source_map(map_path)
        if not found and "?" not in path:
            self.source_map(path + ".map")  # o comentário foi tirado, o .map ficou

    def run(self) -> bool:
        landing = self.home()
        if landing is None:
            return False
        path, resp = landing
        self.secrets(path, resp.body)
        html = resp.body[:MAX_BODY].decode("utf-8", "replace")
        seen: list[str] = []
        for ref in _SCRIPT_SRC.findall(html):
            script = self._path(path, ref)
            if script is not None and script not in seen:
                seen.append(script)
        for script in seen[:MAX_SCRIPTS]:
            self.script(script)
        return True


def scan(
    hostname: str, ip: str, make: Callable[[int, str, Budget], Fetch] | None = None
) -> list[dict[str, object]]:
    budget = Budget()

    def default(port: int, scheme: str, b: Budget) -> Fetch:
        return make_fetch(hostname, ip, port, scheme, b)

    for port, scheme in ((443, "https"), (80, "http")):
        s = Scan(hostname, port, scheme, (make or default)(port, scheme, budget))
        if s.run():
            s.out.append(
                {
                    "tipo": "resumo",
                    "porta": port,
                    "pedidos": budget.requests,
                    "scripts": s.scripts,
                }
            )
            return s.out
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="jsscan")
    parser.add_argument("--host", required=True)
    parser.add_argument("--ip", required=True)
    args = parser.parse_args(argv)
    ip = str(ipaddress.ip_address(args.ip))
    host = str(args.host).lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", host) or host.startswith("-"):
        parser.error("nome inválido")
    for row in scan(host, ip):
        sys.stdout.write(json.dumps(row, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
