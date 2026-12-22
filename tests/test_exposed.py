"""Serviços que não deviam estar abertos à Internet (ADR 0049)."""

from __future__ import annotations

import uuid
from decimal import Decimal

import pytest

from perimetro.reports import compliance, executive, remediation
from perimetro.scanners import exposed as x


@pytest.mark.parametrize(
    ("port", "service", "product", "key", "identified"),
    [
        (6379, "redis", "Redis key-value store", "redis", True),
        (16379, "redis", "", "redis", True),  # porta não habitual, nome reconhecido
        (27017, "mongod", "MongoDB 7.0.2", "mongodb", True),
        (27017, "unknown", "", "mongodb", False),  # só a porta
        (2375, "http", "Docker", "docker", True),  # API do Docker fala HTTP
        (2375, "http", "", "docker", False),
        (9200, "http", "Elasticsearch REST API", "elasticsearch", True),
        (3389, "ms-wbt-server", "Microsoft Terminal Services", "rdp", True),
        (445, "microsoft-ds", "", "smb", True),
        (5985, "wsman", "", "winrm", True),
        (3306, "mysql", "MariaDB", "mysql", True),
        (21, "ftp", "vsftpd", "ftp", True),
        (11211, "memcache", "", "memcached", True),
    ],
)
def test_classify(port: int, service: str, product: str, key: str, identified: bool) -> None:
    found = x.classify(port, service, product)
    assert found is not None
    assert (found.service.key, found.identified) == (key, identified)


@pytest.mark.parametrize(
    ("port", "service", "product"),
    [
        (22, "ssh", "OpenSSH"),
        (443, "http", "nginx"),
        (8080, "http-proxy", ""),
        (6379, "ssh", "OpenSSH"),  # nome conhecido e diferente: conta o nome, não a porta
    ],
)
def test_ordinary_services_are_not_flagged(port: int, service: str, product: str) -> None:
    assert x.classify(port, service, product) is None


def test_catalog_is_consistent() -> None:
    keys = [s.key for s in x.CATALOG]
    assert len(keys) == len(set(keys))
    assert all(s.tier in x.SCORE for s in x.CATALOG)
    assert all(s.rule.startswith(x.RULE_PREFIX) and s.ports and s.why for s in x.CATALOG)
    assert {"docker", "redis", "mongodb", "rdp", "smb"} <= set(keys)
    assert tuple(sorted(set(x.EXTRA_PORTS))) == x.EXTRA_PORTS
    # Entre cada nível e o seguinte cabe a penalização de "só a porta" (10).
    assert all(v - 10 > 0 for v in x.SCORE.values())


def test_rationale_says_how_it_was_seen_and_what_was_not_done() -> None:
    found = x.classify(27017, "unknown")
    assert found is not None
    text = " ".join(x.rationale(found, 27017, ""))
    assert "porta 27017" in text and "não confirmou" in text and "não tentou" in text
    found = x.classify(6379, "redis", "Redis key-value store")
    assert found is not None
    assert (
        "o nmap identificou Redis (Redis key-value store)"
        in x.rationale(found, 6379, "Redis key-value store")[0]
    )


def test_dedup_key_is_per_port_and_service() -> None:
    org = uuid.uuid4()
    a = x.dedup_key(org, "h.example.pt", "81.92.200.10", 6379, "redis")
    assert len(a) == 64
    assert a != x.dedup_key(org, "h.example.pt", "81.92.200.10", 6380, "redis")
    assert a != x.dedup_key(uuid.uuid4(), "h.example.pt", "81.92.200.10", 6379, "redis")


def test_every_rule_has_remedy_compliance_and_action() -> None:
    for s in x.CATALOG:
        remedy = remediation.remedy_for(s.rule, None, kev=False, host="h", dominio="d")
        assert remedy is not None and "h" in remedy.titulo
        assert "A.8.20" in compliance.mapping(None, s.rule).iso
        finding = executive.OpenFinding("P1", Decimal(85), None, s.rule, False, "h", 6379, "Redis")
        assert executive.action_text(finding).startswith("Fechar à Internet")
