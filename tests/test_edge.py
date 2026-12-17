"""Equipamento de borda cruzado com o KEV (ADR 0033)."""

from __future__ import annotations

import gzip
import json
import time
from datetime import date, timedelta

import pytest

from perimetro.core.errors import FeedValidationError
from perimetro.intel import edge
from perimetro.intel.edge import CATALOG, KevRecord
from perimetro.intel.feeds import epss_score_date, gunzip_limited, parse_kev

TODAY = date(2026, 12, 17)

# Pares (fabricante, produto) tal como aparecem no catálogo KEV real (versão 2026.12.16).
REAL_KEV_NAMES = {
    "fortinet_fortigate": [("Fortinet", "FortiOS"), ("Fortinet", "FortiOS and FortiProxy SSL-VPN")],
    "ivanti_connect_secure": [
        ("Ivanti", "Connect Secure"),
        ("Pulse Secure", "Pulse Connect Secure"),
    ],
    "citrix_netscaler": [("Citrix", "NetScaler ADC and NetScaler Gateway")],
    "paloalto_panos": [("Palo Alto Networks", "PAN-OS")],
    "sonicwall": [("SonicWall", "SMA1000 Appliances"), ("SonicWall", "SonicOS SSLVPN")],
    "cisco_asa": [
        ("Cisco", "Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)")
    ],
    "microsoft_exchange": [("Microsoft", "Exchange Server")],
    "microsoft_sharepoint": [("Microsoft", "SharePoint Server")],
    "vmware_vcenter_esxi": [("VMware", "vCenter Server"), ("VMware", "ESXi")],
    "f5_bigip": [("F5", "BIG-IP")],
    "zimbra": [("Synacor", "Zimbra Collaboration Suite (ZCS)")],
    "mikrotik_routeros": [("MikroTik", "RouterOS")],
    "zyxel": [("Zyxel", "Multiple Firewalls")],
    "sophos_firewall": [("Sophos", "SFOS")],
    "watchguard_firebox": [("WatchGuard", "Firebox")],
    "checkpoint_gateway": [("Check Point", "Quantum Security Gateways")],
    "atlassian_confluence": [("Atlassian", "Confluence Data Center and Server")],
    "roundcube": [("Roundcube", "Webmail")],
    "connectwise_screenconnect": [("ConnectWise", "ScreenConnect")],
    "progress_moveit": [("Progress", "MOVEit Transfer")],
    "draytek_vigor": [("DrayTek", "Vigor Routers")],
    "qnap_nas": [("QNAP", "QTS")],
}

# Texto como o nmap -sV ou o httpx o devolvem para cada produto.
DETECTED = {
    "fortinet_fortigate": "Fortinet FortiGate firewall http config",
    "ivanti_connect_secure": "Pulse Secure VPN",
    "citrix_netscaler": "Citrix NetScaler httpd",
    "paloalto_panos": "Palo Alto Networks GlobalProtect Gateway httpd",
    "sonicwall": "SonicWALL firewall http config",
    "cisco_asa": "Cisco ASA SSL VPN",
    "microsoft_exchange": "Microsoft Exchange smtpd",
    "microsoft_sharepoint": "Microsoft SharePoint",
    "vmware_vcenter_esxi": "VMware ESXi SOAP API 7.0.3",
    "f5_bigip": "F5 BIG-IP load balancer http proxy",
    "zimbra": "Zimbra http config",
    "mikrotik_routeros": "MikroTik RouterOS sshd",
    "zyxel": "ZyXEL ZyWALL http config",
    "sophos_firewall": "Sophos UTM http admin",
    "watchguard_firebox": "WatchGuard Firebox admin",
    "checkpoint_gateway": "Check Point Firewall-1",
    "atlassian_confluence": "Atlassian Confluence",
    "roundcube": "Roundcube Webmail",
    "connectwise_screenconnect": "ScreenConnect Remote Support",
    "progress_moveit": "MOVEit Transfer",
    "draytek_vigor": "DrayTek Vigor router http config",
    "qnap_nas": "QNAP NAS http config",
}

NOT_EDGE = [
    "nginx 1.18.0 cpe:/a:igor_sysoev:nginx:1.18.0",
    "Apache httpd 2.4.49",
    "Microsoft IIS httpd 10.0",
    "OpenSSH 8.9p1 Ubuntu",
    "Postfix smtpd",
    "",
]


def test_catalog_keys_are_unique_and_all_tested() -> None:
    keys = [c.key for c in CATALOG]
    assert len(keys) == len(set(keys))
    assert set(keys) == set(REAL_KEV_NAMES) == set(DETECTED)


@pytest.mark.parametrize("key", sorted(REAL_KEV_NAMES))
def test_catalog_matches_real_kev_names(key: str) -> None:
    item = next(c for c in CATALOG if c.key == key)
    for vendor, product in REAL_KEV_NAMES[key]:
        rec = KevRecord("CVE-2026-0001", vendor, product, TODAY, False)
        assert edge.kev_for(item, [rec]), (key, vendor, product)


@pytest.mark.parametrize("key", sorted(DETECTED))
def test_detection_from_banners(key: str) -> None:
    found = edge.identify(DETECTED[key])
    assert found is not None and found.key == key


@pytest.mark.parametrize("text", NOT_EDGE)
def test_common_servers_are_not_edge(text: str) -> None:
    assert edge.identify(text) is None


def test_other_vendor_products_are_not_matched() -> None:
    """A Fortinet tem FortiClient EMS no KEV: não conta para um FortiGate."""
    item = next(c for c in CATALOG if c.key == "fortinet_fortigate")
    recs = [
        KevRecord("CVE-2026-0001", "Fortinet", "FortiClient EMS", TODAY, False),
        KevRecord("CVE-2026-0002", "Microsoft", "FortiOS", TODAY, False),
    ]
    assert edge.kev_for(item, recs) == ()


def _match(*added: tuple[date, bool]) -> edge.EdgeMatch:
    recs = [
        KevRecord(f"CVE-2026-{i:04d}", "Fortinet", "FortiOS", d, r)
        for i, (d, r) in enumerate(added, start=1000)
    ]
    found = edge.match("FortiGate", recs)
    assert found is not None
    return found


def test_tiers() -> None:
    recent = edge.prioritize_edge(_match((TODAY - timedelta(days=3), False)), TODAY)
    assert recent.tier == "P1" and recent.needs_confirmation and recent.deadline_days == 3
    assert "CVE-2026-1000" in " ".join(recent.rationale)
    old_rw = edge.prioritize_edge(_match((date(2024, 1, 1), True)), TODAY)
    assert old_rw.tier == "P2" and "ransomware" in " ".join(old_rw.rationale)
    old = edge.prioritize_edge(_match((date(2023, 1, 1), False)), TODAY)
    assert old.tier == "P3"
    edge_31 = edge.prioritize_edge(_match((TODAY - timedelta(days=31), False)), TODAY)
    assert edge_31.tier == "P3"
    for p in (recent, old_rw, old):
        assert any("confirmar" in r for r in p.rationale)
        assert 0 <= p.score <= 100


def test_most_recent_listed_first_and_capped() -> None:
    found = _match(*[(TODAY - timedelta(days=i), False) for i in range(10)])
    assert found.entries[0].date_added == TODAY
    listed = next(r for r in edge.prioritize_edge(found, TODAY).rationale if "CVE-" in r)
    assert listed.count("CVE-") == edge.MAX_LISTED


def test_dedup_key_is_stable_and_specific() -> None:
    a = edge.dedup_key("org", "vpn.exemplo.pt", "81.92.200.10", 443, "fortinet_fortigate")
    assert a == edge.dedup_key("org", "vpn.exemplo.pt", "81.92.200.10", 443, "fortinet_fortigate")
    assert a != edge.dedup_key("org", "vpn.exemplo.pt", "81.92.200.10", 10443, "fortinet_fortigate")
    assert len(a) == 64


def test_hostile_banner_is_bounded_and_fast() -> None:
    """O banner vem do alvo: texto enorme é cortado e as expressões não explodem."""
    text = edge.service_text("a" * 100_000 + " FortiGate", "x" * 10_000, ["cpe:/" * 5000])
    assert len(text) == edge.MAX_TEXT
    start = time.perf_counter()
    for c in CATALOG:
        c.detect.search("forti" * 20_000)
        c.product.search("sma " * 20_000)
    assert time.perf_counter() - start < 1.0


def test_kev_vendor_and_product_are_parsed_and_bounded() -> None:
    entry = {
        "cveID": "CVE-2026-1234",
        "dateAdded": "2026-12-16",
        "vendorProject": "Fortinet",
        "product": "FortiOS",
    }
    cat = parse_kev(
        json.dumps(
            {
                "catalogVersion": "2026.12.16",
                "dateReleased": "x",
                "count": 1,
                "vulnerabilities": [entry],
            }
        ).encode()
    )
    assert (cat.vulnerabilities[0].vendorProject, cat.vulnerabilities[0].product) == (
        "Fortinet",
        "FortiOS",
    )
    entry["product"] = "x" * 129
    with pytest.raises(FeedValidationError):
        parse_kev(
            json.dumps(
                {"catalogVersion": "v", "dateReleased": "x", "count": 1, "vulnerabilities": [entry]}
            ).encode()
        )


def test_gunzip_limited() -> None:
    assert gunzip_limited(gzip.compress(b"ola")) == b"ola"
    bomb = gzip.compress(b"\0" * 2_000_000)
    with pytest.raises(FeedValidationError, match="limite"):
        gunzip_limited(bomb, limit=1_000_000)
    with pytest.raises(FeedValidationError):
        gunzip_limited(b"\x1f\x8bnao e gzip")
    with pytest.raises(FeedValidationError, match="truncado"):
        gunzip_limited(gzip.compress(b"abc" * 1000)[:-12])


def test_epss_score_date() -> None:
    raw = b"#model_version:v2025.03.14,score_date:2026-12-16T12:55:00Z\ncve,epss,percentile\n"
    assert epss_score_date(raw) == date(2026, 12, 16)
    with pytest.raises(FeedValidationError):
        epss_score_date(b"cve,epss\n")
    with pytest.raises(FeedValidationError):
        epss_score_date(b"#model_version:v1,score_date:2026-13-45\n")
