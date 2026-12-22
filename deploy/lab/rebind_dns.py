"""Servidor DNS autoritativo de rebinding (só no laboratório; nunca em produção).

Serve as zonas rb.example.com e rbx.example.com, para onde o resolver do laboratório
encaminha (stub-zone). A resposta A de qualquer nome nessas zonas é o IP escrito pelo
teste em $REBIND_DIR/ip, lido a cada consulta, com TTL 0: o atacante muda o DNS entre
o planeamento e a execução do scan, ou a meio. Regista cada consulta em stdout.

Só a biblioteca padrão: o mínimo de DNS (RFC 1035) para A, NS, SOA e NODATA.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from pathlib import Path

ZONES = ("rb.example.com", "rbx.example.com")
STATE = Path(os.environ.get("REBIND_DIR", "/etc/lab/rebind"))
A, NS, SOA = 1, 2, 6


def _name(data: bytes, pos: int) -> tuple[str, int]:
    labels = []
    while True:
        length = data[pos]
        if length == 0:
            return ".".join(labels), pos + 1
        if length & 0xC0:
            raise ValueError("compressão não esperada na pergunta")
        labels.append(data[pos + 1 : pos + 1 + length].decode("ascii").lower())
        pos += 1 + length


def _wire(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def _rr(name: str, rtype: int, ttl: int, rdata: bytes) -> bytes:
    return _wire(name) + struct.pack(">HHIH", rtype, 1, ttl, len(rdata)) + rdata


def _soa(zone: str) -> bytes:
    rdata = _wire(f"ns.{zone}") + _wire(f"lab.{zone}") + struct.pack(">IIIII", 1, 60, 60, 60, 0)
    return _rr(zone, SOA, 0, rdata)


def current_ip() -> str | None:
    try:
        value = (STATE / "ip").read_text().strip()
        return str(ipaddress.IPv4Address(value))
    except (OSError, ValueError):
        return None


def answer(query: bytes) -> bytes | None:
    if len(query) < 12:
        return None
    qid, _flags, qdcount = struct.unpack(">HHH", query[:6])
    if qdcount != 1:
        return None
    qname, pos = _name(query, 12)
    qtype, _qclass = struct.unpack(">HH", query[pos : pos + 4])
    question = query[12 : pos + 4]
    zone = next((z for z in ZONES if qname == z or qname.endswith("." + z)), None)
    if zone is None:
        flags, answers, authority = 0x8405, [], []  # REFUSED
    else:
        flags, answers, authority = 0x8400, [], []  # resposta autoritativa
        ip = current_ip()
        if qtype == A and ip is not None and qname != zone:
            answers.append(_rr(qname, A, 0, socket.inet_aton(ip)))
        elif qtype == NS and qname == zone:
            answers.append(_rr(zone, NS, 0, _wire(f"ns.{zone}")))
        elif qtype == SOA and qname == zone:
            answers.append(_soa(zone))
        else:
            authority.append(_soa(zone))
        print(f"DNS {qname} tipo={qtype} -> {ip if answers and qtype == A else '-'}", flush=True)
    header = struct.pack(">HHHHHH", qid, flags, 1, len(answers), len(authority), 0)
    return header + question + b"".join(answers) + b"".join(authority)


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Só na rede dns-upstream (IP fixo em compose.lab.yaml), de onde pergunta o unbound.
    sock.bind((os.environ.get("REBIND_LISTEN", "172.31.247.53"), 53))
    print("DNS de rebinding pronto", flush=True)
    while True:
        data, peer = sock.recvfrom(512)
        try:
            reply = answer(data)
        except (ValueError, IndexError, struct.error, UnicodeDecodeError):
            continue
        if reply is not None:
            sock.sendto(reply, peer)


if __name__ == "__main__":
    main()
