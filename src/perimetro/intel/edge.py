"""Equipamento de borda exposto cruzado com o catálogo KEV (ADR 0033).

Os ataques que mais prejudicam PME (ransomware, roubo de VPN) entram quase sempre por
equipamento de borda: firewalls com SSL-VPN, gateways de acesso remoto, servidores de
email e consolas de virtualização. Muitas vezes nenhum template do nuclei confirma a CVE,
mas o nmap ou o httpx identificam o produto. Este módulo liga esse produto às entradas do
KEV do mesmo fabricante e produto.

O que este achado diz, e o que não diz:

* Diz: "este produto está exposto à Internet e tem vulnerabilidades exploradas
  ativamente; N delas entraram no KEV nos últimos 30 dias".
* Não diz que a versão instalada é vulnerável. O KEV não traz intervalos de versões e um
  banner pode mentir. Por isso a confiança é sempre ``potencial`` e o achado pede
  confirmação da versão.

O catálogo de produtos é curto, revisto à mão e testado contra os nomes reais do KEV
(``tests/test_edge.py``). Expressões só com classes simples e sem repetições aninhadas:
o texto vem de banners controlados pelo alvo (ReDoS).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, timedelta

from perimetro.intel.scoring import Priority

RULE = "produto_borda_kev"
RECENT_DAYS = 30
MAX_LISTED = 5
MAX_TEXT = 512


@dataclass(frozen=True, slots=True)
class EdgeProduct:
    key: str
    name: str  # nome para o relatório
    detect: re.Pattern[str]  # aplicado a "produto versão CPE..." do serviço
    vendor: re.Pattern[str]  # vendorProject do KEV
    product: re.Pattern[str]  # product do KEV


def _p(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE)


CATALOG: tuple[EdgeProduct, ...] = (
    EdgeProduct(
        "fortinet_fortigate",
        "Fortinet FortiGate (FortiOS)",
        _p(r"\bforti(gate|os)\b|cpe:/[ao]:fortinet:fortios"),
        _p(r"^fortinet$"),
        _p(r"fortios|fortiproxy|multiple products"),
    ),
    EdgeProduct(
        "ivanti_connect_secure",
        "Ivanti Connect Secure / Pulse Secure",
        _p(r"\bivanti connect secure\b|\bpulse (connect )?secure\b"),
        _p(r"^(ivanti|pulse secure)$"),
        _p(r"connect secure"),
    ),
    EdgeProduct(
        "citrix_netscaler",
        "Citrix NetScaler ADC / Gateway",
        _p(r"\bnetscaler\b|\bcitrix (adc|gateway)\b"),
        _p(r"^citrix$"),
        _p(r"netscaler|application delivery controller"),
    ),
    EdgeProduct(
        "paloalto_panos",
        "Palo Alto Networks PAN-OS / GlobalProtect",
        _p(r"\bpan-?os\b|\bglobalprotect\b|\bpalo alto networks\b"),
        _p(r"^palo alto networks$"),
        _p(r"^pan-os$"),
    ),
    EdgeProduct(
        "sonicwall",
        "SonicWall (SonicOS / SMA)",
        _p(r"\bsonicwall\b|\bsonicos\b"),
        _p(r"^sonicwall$"),
        _p(r"sonicos|sma|sslvpn|secure remote access"),
    ),
    EdgeProduct(
        "cisco_asa",
        "Cisco ASA / Firepower",
        _p(r"\bcisco (asa|adaptive security)|\bfirepower\b|cpe:/[ao]:cisco:adaptive_security"),
        _p(r"^cisco$"),
        _p(r"adaptive security|\basa\b|firepower|anyconnect"),
    ),
    EdgeProduct(
        "microsoft_exchange",
        "Microsoft Exchange",
        _p(r"\bmicrosoft exchange\b|\boutlook web (app|access)\b|cpe:/a:microsoft:exchange"),
        _p(r"^microsoft$"),
        _p(r"^exchange( server)?$"),
    ),
    EdgeProduct(
        "microsoft_sharepoint",
        "Microsoft SharePoint",
        _p(r"\bsharepoint\b"),
        _p(r"^microsoft$"),
        _p(r"sharepoint"),
    ),
    EdgeProduct(
        "vmware_vcenter_esxi",
        "VMware vCenter / ESXi",
        _p(r"\bvmware (vcenter|esxi)\b|\bvsphere\b|cpe:/[ao]:vmware:(vcenter|esxi)"),
        _p(r"^vmware$"),
        _p(r"vcenter|esxi"),
    ),
    EdgeProduct(
        "f5_bigip",
        "F5 BIG-IP",
        _p(r"\bbig-?ip\b"),
        _p(r"^f5$"),
        _p(r"big-ip"),
    ),
    EdgeProduct(
        "zimbra",
        "Zimbra Collaboration",
        _p(r"\bzimbra\b"),
        _p(r"^(synacor|zimbra)$"),
        _p(r"zimbra"),
    ),
    EdgeProduct(
        "mikrotik_routeros",
        "MikroTik RouterOS",
        _p(r"\bmikrotik\b|\brouteros\b"),
        _p(r"^mikrotik$"),
        _p(r"routeros"),
    ),
    EdgeProduct(
        "zyxel",
        "Zyxel (firewalls e NAS)",
        _p(r"\bzyxel\b"),
        _p(r"^zyxel$"),
        _p(r"firewall|multiple products|nas"),
    ),
    EdgeProduct(
        "sophos_firewall",
        "Sophos Firewall / UTM",
        _p(r"\bsophos\b"),
        _p(r"^sophos$"),
        _p(r"firewall|sfos|utm|cyberoam"),
    ),
    EdgeProduct(
        "watchguard_firebox",
        "WatchGuard Firebox",
        _p(r"\bwatchguard\b|\bfirebox\b"),
        _p(r"^watchguard$"),
        _p(r"firebox"),
    ),
    EdgeProduct(
        "checkpoint_gateway",
        "Check Point Security Gateway",
        _p(r"\bcheck ?point\b"),
        _p(r"^check point$"),
        _p(r"gateway|multiple products"),
    ),
    EdgeProduct(
        "atlassian_confluence",
        "Atlassian Confluence",
        _p(r"\bconfluence\b"),
        _p(r"^atlassian$"),
        _p(r"confluence"),
    ),
    EdgeProduct(
        "roundcube",
        "Roundcube Webmail",
        _p(r"\broundcube\b"),
        _p(r"^roundcube$"),
        _p(r"webmail"),
    ),
    EdgeProduct(
        "connectwise_screenconnect",
        "ConnectWise ScreenConnect",
        _p(r"\bscreenconnect\b"),
        _p(r"^connectwise$"),
        _p(r"screenconnect"),
    ),
    EdgeProduct(
        "progress_moveit",
        "Progress MOVEit Transfer",
        _p(r"\bmoveit\b"),
        _p(r"^progress$"),
        _p(r"moveit"),
    ),
    EdgeProduct(
        "draytek_vigor",
        "DrayTek Vigor",
        _p(r"\bdraytek\b|\bvigor\b"),
        _p(r"^draytek$"),
        _p(r"vigor"),
    ),
    EdgeProduct(
        "qnap_nas",
        "QNAP NAS (QTS)",
        _p(r"\bqnap\b|\bqts\b"),
        _p(r"^qnap( systems)?$"),
        _p(r"nas|network.attached|qts|photo station"),
    ),
)


@dataclass(frozen=True, slots=True)
class KevRecord:
    cve: str
    vendor: str
    product: str
    date_added: date
    ransomware: bool


@dataclass(frozen=True, slots=True)
class EdgeMatch:
    product: EdgeProduct
    entries: tuple[KevRecord, ...]  # mais recentes primeiro


def service_text(product: str, version: str, cpes: Iterable[str]) -> str:
    """Texto do serviço onde se procura o produto (limitado: vem do alvo)."""
    return " ".join([product, version, *cpes])[:MAX_TEXT]


def identify(text: str) -> EdgeProduct | None:
    for item in CATALOG:
        if item.detect.search(text):
            return item
    return None


def kev_for(item: EdgeProduct, kev: Iterable[KevRecord]) -> tuple[KevRecord, ...]:
    hits = [k for k in kev if item.vendor.search(k.vendor) and item.product.search(k.product)]
    return tuple(sorted(hits, key=lambda k: (k.date_added, k.cve), reverse=True))


def match(text: str, kev: Iterable[KevRecord]) -> EdgeMatch | None:
    item = identify(text)
    if item is None:
        return None
    entries = kev_for(item, kev)
    return EdgeMatch(item, entries) if entries else None


def prioritize_edge(found: EdgeMatch, today: date) -> Priority:
    """P1 se alguma CVE deste produto entrou no KEV nos últimos 30 dias; P2 se alguma é
    usada em ransomware; P3 nos restantes casos. Sempre a pedir confirmação da versão."""
    recent = [k for k in found.entries if k.date_added >= today - timedelta(days=RECENT_DAYS)]
    ransomware = [k for k in found.entries if k.ransomware]
    listed = ", ".join(k.cve for k in (recent or list(found.entries))[:MAX_LISTED])
    why = [
        f"{found.product.name} exposto à Internet. O catálogo CISA KEV tem "
        f"{len(found.entries)} vulnerabilidades deste produto exploradas ativamente."
    ]
    if recent:
        tier = "P1"
        why.append(
            f"{len(recent)} entraram no KEV nos últimos {RECENT_DAYS} dias ({listed}): "
            "confirmar já a versão e aplicar as correções do fabricante."
        )
    elif ransomware:
        tier = "P2"
        why.append(f"Usadas em campanhas de ransomware: {listed}.")
    else:
        tier = "P3"
        why.append(f"As mais recentes: {listed}.")
    if ransomware and recent:
        why.append("Algumas estão associadas a campanhas de ransomware.")
    why.append("Deteção pelo produto, não pela versão: confirmar antes de agir.")
    score = min(100.0, 60.0 + 8.0 * len(recent) + (10.0 if ransomware else 0.0))
    deadline = {"P1": 3, "P2": 7, "P3": 30}[tier]
    return Priority(tier, round(score, 1), deadline, True, tuple(why))


def dedup_key(org: object, hostname: str, ip: str, port: int, product_key: str) -> str:
    """Igual no processador e na reavaliação diária: o mesmo achado nunca é duplicado."""
    raw = "|".join(map(str, (org, hostname, ip, port, RULE, product_key, "kev")))
    return hashlib.sha256(raw.encode()).hexdigest()


def kev_records(rows: Iterable[Mapping[str, object]]) -> tuple[KevRecord, ...]:
    out = []
    for r in rows:
        added = r["date_added"]
        if not isinstance(added, date):
            raise TypeError("date_added tem de ser uma data")
        out.append(
            KevRecord(
                cve=str(r["cve"]),
                vendor=str(r["vendor"]),
                product=str(r["product"]),
                date_added=added,
                ransomware=bool(r["ransomware"]),
            )
        )
    return tuple(out)
