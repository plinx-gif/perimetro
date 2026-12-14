"""Interpretação segura do XML do Nmap.

* defusedxml com DTD proibido: bloqueia XXE e "billion laughs". O nmap real escreve
  sempre ``<!DOCTYPE nmaprun>`` (sem subconjunto interno); só essa declaração exata é
  retirada antes do parsing, qualquer outra DTD continua a rejeitar o XML.
* Limite de tamanho antes do parsing.
* Todos os campos de texto passam por clean_text; números são validados.
* Só aceita resultados para IP que constem do plano (verificação feita pelo chamador
  através de ``expected_ips``), o que impede um worker de "inventar" alvos.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

# B405: só o tipo; o parsing é defusedxml
from xml.etree.ElementTree import Element  # nosec B405

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from perimetro.core.errors import ScanOutputError
from perimetro.core.sanitize import clean_text

MAX_XML_BYTES = 10 * 1024 * 1024
_NMAP_DOCTYPE = b"<!DOCTYPE nmaprun>"
MAX_PORTS_PER_HOST = 65535


@dataclass(frozen=True, slots=True)
class ServiceObservation:
    ip: str
    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    cpes: tuple[str, ...]


def _parse_port(ip: str, port: Element) -> ServiceObservation | None:
    protocol = port.get("protocol", "")
    if protocol not in ("tcp", "udp"):
        return None
    try:
        portid = int(port.get("portid", ""))
    except ValueError as exc:
        raise ScanOutputError("porta não numérica") from exc
    if not 1 <= portid <= 65535:
        raise ScanOutputError("porta fora do intervalo")
    state_el = port.find("state")
    svc = port.find("service")
    attrs = svc.attrib if svc is not None else {}
    cpes = tuple(
        clean_text(c.text, 256)
        for c in (svc.findall("cpe") if svc is not None else [])
        if c.text and c.text.startswith("cpe:/")
    )
    return ServiceObservation(
        ip=ip,
        port=portid,
        protocol=protocol,
        state=clean_text(state_el.get("state") if state_el is not None else "", 32),
        service=clean_text(attrs.get("name"), 64),
        product=clean_text(attrs.get("product"), 256),
        version=clean_text(attrs.get("version"), 128),
        cpes=cpes[:16],
    )


def _host_ip(host: Element, expected_ips: frozenset[str]) -> str | None:
    address = host.find("address[@addrtype='ipv4']")
    if address is None:
        address = host.find("address[@addrtype='ipv6']")
    if address is None:
        return None
    try:
        ip = str(ipaddress.ip_address(address.get("addr", "")))
    except ValueError as exc:
        raise ScanOutputError("endereço inválido no XML") from exc
    if ip not in expected_ips:
        raise ScanOutputError(f"resultado para IP fora do plano: {ip}")
    return ip


def parse_nmap_xml(data: bytes, expected_ips: frozenset[str]) -> list[ServiceObservation]:
    if len(data) > MAX_XML_BYTES:
        raise ScanOutputError("XML do Nmap acima do limite")
    head = data[:512]
    if head.count(_NMAP_DOCTYPE) == 1:
        data = data.replace(_NMAP_DOCTYPE, b"", 1)
    try:
        root = ElementTree.fromstring(data, forbid_dtd=True)
    except (DefusedXmlException, ElementTree.ParseError) as exc:
        raise ScanOutputError(f"XML do Nmap inválido: {type(exc).__name__}") from exc
    if root.tag != "nmaprun":
        raise ScanOutputError("raiz do XML não é nmaprun")

    results: list[ServiceObservation] = []
    for host in root.iter("host"):
        ip = _host_ip(host, expected_ips)
        if ip is None:
            continue
        ports = host.findall("ports/port")
        if len(ports) > MAX_PORTS_PER_HOST:
            raise ScanOutputError("número de portas impossível")
        for port in ports:
            obs = _parse_port(ip, port)
            if obs is not None:
                results.append(obs)
    return results
