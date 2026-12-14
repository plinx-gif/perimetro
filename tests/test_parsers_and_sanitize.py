import pytest

from perimetro.core.errors import ScanOutputError
from perimetro.core.sanitize import clean_text, csv_safe, safe_url
from perimetro.scanners.nmap_parser import parse_nmap_xml

XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap"><host><address addr="81.92.200.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx&lt;script&gt;" version="1.18.0">
<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe><cpe>javascript:alert(1)</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH\u202e" version="8.2p1"/></port>
</ports></host></nmaprun>""".encode()


def test_parse_valid():
    obs = parse_nmap_xml(XML, frozenset({"81.92.200.10"}))
    assert [(o.port, o.service) for o in obs] == [(443, "https"), (22, "ssh")]
    assert obs[0].cpes == ("cpe:/a:igor_sysoev:nginx:1.18.0",)
    assert obs[0].product == "nginx<script>"  # texto guardado tal como é; React escapa
    assert "\u202e" not in obs[1].product


def test_result_outside_manifest_rejected():
    with pytest.raises(ScanOutputError, match="fora do plano"):
        parse_nmap_xml(XML, frozenset({"81.92.200.11"}))


def test_xxe_and_dtd_rejected():
    evil = b"""<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<nmaprun><host><address addr="81.92.200.10" addrtype="ipv4"/></host>&x;</nmaprun>"""
    with pytest.raises(ScanOutputError):
        parse_nmap_xml(evil, frozenset({"81.92.200.10"}))


def test_billion_laughs_rejected():
    lol = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    with pytest.raises(ScanOutputError):
        parse_nmap_xml(lol, frozenset())


@pytest.mark.parametrize("data", [b"", b"<a/>", b"not xml", b"x" * (11 * 1024 * 1024)])
def test_garbage(data):
    with pytest.raises(ScanOutputError):
        parse_nmap_xml(data, frozenset())


def test_bad_port():
    bad = XML.replace(b'portid="22"', b'portid="99999"')
    with pytest.raises(ScanOutputError):
        parse_nmap_xml(bad, frozenset({"81.92.200.10"}))


def test_clean_text():
    assert clean_text("a\x1b[31mred\x1b[0m\nb\x00c") == "ared b c"
    assert clean_text("abc" + chr(0x202E) + "dcba") == "abc dcba"
    assert len(clean_text("x" * 5000)) == 1024
    assert clean_text(None) == ""


@pytest.mark.parametrize(
    "v", ['=HYPERLINK("http://x")', "+1+1", "-2", "@SUM(A1)", chr(0xFF1D) + "cmd"]
)
def test_csv_injection_neutralized(v):
    assert csv_safe(v).startswith("'")


def test_csv_plain():
    assert csv_safe("nginx 1.18") == "nginx 1.18"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://exemplo.pt/a?b=1#c", "https://exemplo.pt/a?b=1#c"),
        ("HTTP://Exemplo.pt:8080/x", "http://exemplo.pt:8080/x"),
        ("https://[2a00:1450::1]/", "https://[2a00:1450::1]/"),
    ],
)
def test_safe_url_accepts(url, expected):
    assert safe_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        " javascript:alert(1)",
        "data:text/html,x",
        "vbscript:x",
        "//evil.pt/x",
        "/relativo",
        "https://user:pw@exemplo.pt/",
        "https://exemplo.pt@evil.pt/",
        "https://exemplo.pt:99999/",
        "https:///x",
        "java\tscript:alert(1)",
        "https://exemplo.pt/\x00",
        "ftp://exemplo.pt/",
        None,
        42,
        "https://" + "a" * 3000 + ".pt",
    ],
)
def test_safe_url_rejects(url):
    assert safe_url(url) is None


REAL_NMAP_HEAD = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
    b'<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>\n'
)


def test_real_nmap_doctype_is_accepted() -> None:
    # Encontrado no laboratório: o nmap 7.94 escreve sempre <!DOCTYPE nmaprun>.
    xml = REAL_NMAP_HEAD + (
        b'<nmaprun><host><address addr="81.92.200.10" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="443"><state state="open"/>'
        b'<service name="http" product="nginx"/></port></ports></host></nmaprun>'
    )
    (svc,) = parse_nmap_xml(xml, frozenset({"81.92.200.10"}))
    assert (svc.port, svc.state, svc.product) == (443, "open", "nginx")


def test_only_the_exact_nmap_doctype_is_tolerated() -> None:
    for doctype in (
        b"<!DOCTYPE nmaprun [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>",
        b"<!DOCTYPE nmaprun SYSTEM 'http://evil/x.dtd'>",
        b"<!DOCTYPE nmaprun><!DOCTYPE nmaprun>",
    ):
        xml = b'<?xml version="1.0"?>' + doctype + b"<nmaprun></nmaprun>"
        with pytest.raises(ScanOutputError):
            parse_nmap_xml(xml, frozenset())
