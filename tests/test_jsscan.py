"""jsscan e catálogo de segredos (ADR 0035), sem rede externa.

Os segredos de teste são montados por concatenação: nenhum aparece inteiro no
repositório (o gitleaks do CI analisa todo o histórico).
"""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator

import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.scanners import jsscan
from perimetro.scanners.jsonl_parsers import ExposedSecret, ExposedSourceMap, parse_jsscan
from perimetro.scanners.jsscan import Budget, Response, Scan, same_origin_path
from perimetro.scanners.secrets import BY_RULE, CATALOG, find, fingerprint

HOST = "www.empresa.pt"
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc9Q"
GITHUB = "gh" + "p_" + "R4nd0mT0k3nV4lu3xYz9876qWeRtYuIoPaSd"
AWS = "AK" + "IA" + "Q3EGRTZ7MNXWJP4L"
GOOGLE = "AI" + "za" + "SyD4nT9k8QmPzR7vLx2Jw6Yb3Nc5Hf1Gs0E"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7Zq3kQ9mX4vR2pL8wN5yT1cH6jF0aS3dG7hK2"
SLACK_HOOK = (
    "https://hooks.slack.com/services/T" + "0A1B2C3D4/B" + "5E6F7G8H9/" + "aB3dE5gH7jK9mN1pQ3sT5vX7"
)


def rules(text: str) -> dict[str, str]:
    return {h.rule: h.sample for h in find(text)}


def test_catalog_finds_real_formats_and_never_returns_the_value() -> None:
    text = f'const k="{STRIPE}"; t="{GITHUB}"; a="{AWS}"; g="{GOOGLE}"; h="{SLACK_HOOK}"\n{PEM}'
    found = rules(text)
    assert set(found) == {
        "stripe",
        "github",
        "aws-chave-acesso",
        "google-api",
        "slack-webhook",
        "chave-privada",
    }
    joined = json.dumps(found)
    for secret in (STRIPE, GITHUB, AWS, GOOGLE, SLACK_HOOK):
        assert secret not in joined
        assert secret[-6:] not in joined  # só os dois últimos caracteres
    assert found["stripe"] == f"sk_live_…{STRIPE[-2:]} ({len(STRIPE)} car.)"
    assert "MIIE" not in found["chave-privada"]


def test_tiers_follow_the_damage() -> None:
    assert BY_RULE["stripe"].tier == "P1"
    assert BY_RULE["chave-privada"].tier == "P1"
    assert BY_RULE["aws-chave-acesso"].tier == "P2"
    assert BY_RULE["google-api"].tier == "P4"  # chave de browser, normalmente pública
    assert len({k.rule for k in CATALOG}) == len(CATALOG)


@pytest.mark.parametrize(
    "text",
    [
        "pk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc9Q",  # chave pública da Stripe
        "AK" + "IAIOSFODNN7EXAMPLE",  # exemplo da documentação AWS
        "AK" + "IAAAAAAAAAAAAAAAAA",  # sem variedade
        "sk_" + "live_" + "xxxxxxxxxxxxxxxxxxxxxxxxxx",
        "-----BEGIN PUBLIC KEY-----",
        "ghp_curto",
    ],
)
def test_placeholders_and_public_values_are_ignored(text: str) -> None:
    assert rules(text) == {}


def test_private_keys_are_told_apart_by_their_body() -> None:
    other = PEM.replace("7Zq3", "Q9x2")
    hits = list(find(PEM + "\n" + other + "\n" + PEM))
    assert len(hits) == 2
    assert len({h.fingerprint for h in hits}) == 2


def test_hostile_text_is_bounded() -> None:
    text = ("AKIA" * 200_000) + "a" * 100_000
    assert list(find(text)) == []
    many = "\n".join(f"{AWS[:-4]}{i:04d}".replace("0", "Q") for i in range(200))
    assert len(list(find(many))) <= 50


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("/static/app.js", "/static/app.js"),
        ("app.js?v=3", "/pt/app.js?v=3"),
        ("https://www.empresa.pt/a.js", "/a.js"),
        ("//www.empresa.pt/a.js", "/a.js"),
        ("https://cdn.terceiro.com/a.js", None),
        ("https://www.empresa.pt:8443/a.js", None),
        ("http://www.empresa.pt/a.js", None),
        ("data:text/javascript,alert(1)", None),
        ("https://www.empresa.pt.mal.com/a.js", None),
        ("/a b.js", None),
    ],
)
def test_only_same_origin_scripts(ref: str, expected: str | None) -> None:
    assert same_origin_path(f"https://{HOST}/pt/", ref, HOST, 443, "https") == expected


def _site(pages: dict[str, Response]) -> tuple[list[str], jsscan.Fetch]:
    asked: list[str] = []
    budget = Budget()

    def fetch(path: str) -> Response | None:
        if not budget.take():
            return None
        asked.append(path)
        return pages.get(path, Response(404, {}, b""))

    return asked, fetch


def _ok(body: str, **headers: str) -> Response:
    return Response(200, headers, body.encode())


SOURCE_MAP = json.dumps(
    {
        "version": 3,
        "sources": ["src/api.ts", "src/main.ts"],
        "sourcesContent": [f'export const KEY = "{STRIPE}"', "main()"],
        "mappings": "AAAA",
    }
)


def test_scan_reads_scripts_maps_and_reports_only_samples() -> None:
    pages = {
        "/": Response(301, {"location": "/pt/"}, b""),
        "/pt/": _ok(
            '<html><script src="/js/app.js"></script>'
            '<script src="https://cdn.terceiro.com/lib.js"></script>'
            f'<script>var maps="{GOOGLE}"</script>'
            '<script src="vendor.js"></script></html>'
        ),
        "/js/app.js": _ok(f'var t="{GITHUB}";\n//# sourceMappingURL=app.js.map'),
        "/js/app.js.map": _ok(SOURCE_MAP),
        "/pt/vendor.js": _ok("console.log(1)", sourcemap="/maps/vendor.map"),
        "/maps/vendor.map": _ok(json.dumps({"version": 3, "sources": ["a"], "mappings": ""})),
    }
    asked, fetch = _site(pages)
    scan = Scan(HOST, 443, "https", fetch)
    assert scan.run()
    assert "https://cdn.terceiro.com/lib.js" not in asked
    assert not any("terceiro" in p for p in asked)
    secrets = {(r["regra"], r["url"]) for r in scan.out if r["tipo"] == "segredo"}
    assert secrets == {
        ("google-api", "/pt/"),
        ("github", "/js/app.js"),
        ("stripe", "/js/app.js.map"),
    }
    maps = {r["url"]: r["codigo"] for r in scan.out if r["tipo"] == "sourcemap"}
    assert maps == {"/js/app.js.map": True, "/maps/vendor.map": False}
    out = json.dumps(scan.out)
    assert STRIPE not in out and GITHUB not in out and GOOGLE not in out


def test_map_without_comment_is_still_found() -> None:
    pages = {
        "/": _ok('<script src="/app.js"></script>'),
        "/app.js": _ok("1"),
        "/app.js.map": _ok(SOURCE_MAP),
    }
    _, fetch = _site(pages)
    scan = Scan(HOST, 443, "https", fetch)
    scan.run()
    assert [r["url"] for r in scan.out if r["tipo"] == "sourcemap"] == ["/app.js.map"]


def test_not_a_map_and_redirects_elsewhere_are_ignored() -> None:
    pages = {
        "/": _ok('<script src="/a.js"></script>'),
        "/a.js": _ok("1"),
        "/a.js.map": _ok("<html>página de erro com 200</html>"),
    }
    _, fetch = _site(pages)
    scan = Scan(HOST, 443, "https", fetch)
    scan.run()
    assert scan.out == []
    _, fetch = _site({"/": Response(302, {"location": "https://outro.pt/"}, b"")})
    assert not Scan(HOST, 443, "https", fetch).run()


def test_redirect_loops_and_request_budget_are_bounded() -> None:
    asked, fetch = _site({"/": Response(302, {"location": "/"}, b"")})
    assert not Scan(HOST, 443, "https", fetch).run()
    assert len(asked) == jsscan.MAX_REDIRECTS + 1
    many = "".join(f'<script src="/s{i}.js"></script>' for i in range(200))
    asked, fetch = _site({"/": _ok(many)})
    Scan(HOST, 443, "https", fetch).run()
    assert len(asked) <= jsscan.MAX_REQUESTS


def test_falls_back_to_http_when_https_is_closed() -> None:
    def make(port: int, scheme: str, budget: Budget) -> jsscan.Fetch:
        if port == 443:
            return lambda path: None
        return _site({"/": _ok(f"<script>k='{AWS}'</script>")})[1]

    out = jsscan.scan(HOST, "192.0.2.10", make)
    assert [(r["tipo"], r["porta"]) for r in out] == [("segredo", 80), ("resumo", 80)]


class _Echo(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None]] = []  # noqa: RUF012 - só no teste

    def do_GET(self) -> None:
        type(self).seen.append((self.path, self.headers.get("Host")))
        body = f"<script>var s='{STRIPE}'</script>".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()


def test_real_fetch_connects_to_the_pinned_ip_with_the_host_header(server: int) -> None:
    fetch = jsscan.make_fetch(HOST, "127.0.0.1", server, "http", Budget())
    resp = fetch("/")
    assert resp is not None and resp.status == 200
    assert _Echo.seen[-1] == ("/", f"{HOST}:{server}")
    # Nome que não resolve: só funciona porque liga ao IP do plano, sem DNS.
    assert "sk_live_" in resp.body.decode()


def test_cli_rejects_bad_arguments() -> None:
    with pytest.raises(SystemExit):
        jsscan.main(["--host", "-x", "--ip", "127.0.0.1"])
    with pytest.raises(ValueError, match="does not appear"):
        jsscan.main(["--host", HOST, "--ip", "nao-e-ip"])


def _line(**row: object) -> bytes:
    return json.dumps(row).encode() + b"\n"


def test_parser_accepts_the_probe_output() -> None:
    raw = (
        _line(
            tipo="segredo",
            porta=443,
            url="/a.js",
            regra="stripe",
            impressao=fingerprint(STRIPE),
            amostra="sk_live_…dc (32 car.)",
        )
        + _line(tipo="sourcemap", porta=443, url="/a.js.map", fontes=3, codigo=True)
        + _line(tipo="resumo", porta=443, pedidos=4, scripts=1)
    )
    items = parse_jsscan(raw)
    assert isinstance(items[0], ExposedSecret) and items[0].rule == "stripe"
    assert isinstance(items[1], ExposedSourceMap) and items[1].has_code


@pytest.mark.parametrize(
    "row",
    [
        {"tipo": "segredo", "porta": 443, "url": "/a", "regra": "inventada", "impressao": "0" * 16},
        {"tipo": "segredo", "porta": 443, "url": "/a", "regra": "stripe", "impressao": "xyz"},
        {"tipo": "segredo", "porta": 443, "url": "http://x/a", "regra": "stripe"},
        {"tipo": "sourcemap", "porta": 443, "url": "/a.map", "fontes": True, "codigo": True},
        {"tipo": "sourcemap", "porta": 443, "url": "/a.map", "fontes": 1, "codigo": "sim"},
        {"tipo": "sourcemap", "porta": 70000, "url": "/a.map", "fontes": 1, "codigo": True},
        {"tipo": "outro", "porta": 443, "url": "/"},
    ],
)
def test_parser_rejects_hostile_rows(row: dict[str, object]) -> None:
    with pytest.raises(ScanOutputError):
        parse_jsscan(_line(**row))


def test_parser_sanitizes_the_sample() -> None:
    raw = _line(
        tipo="segredo",
        porta=443,
        url="/a",
        regra="stripe",
        impressao="0" * 16,
        amostra="\u202e" + "x" * 500,
    )
    (item,) = parse_jsscan(raw)
    assert isinstance(item, ExposedSecret)
    assert len(item.sample) <= 64 and "\u202e" not in item.sample
