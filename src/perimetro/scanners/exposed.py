"""Serviços que não deviam estar abertos à Internet (ADR 0049).

Bases de dados, filas, APIs de orquestração e acessos remotos: abertos à Internet são a
porta de entrada mais comum em ransomware e fugas de dados (bases de dados sem
autenticação apagadas e "resgatadas", APIs do Docker usadas para minerar, RDP atacado
por força bruta). O Perímetro não tenta autenticar-se nem lê dados: só diz que o serviço
está acessível, a partir do nome que o nmap (-sV) identificou ou, sem identificação, da
porta.

A confiança é "detetado" quando o nmap reconheceu o serviço e "potencial" quando só a
porta coincide. O catálogo também acrescenta as portas destes serviços à lista do nmap:
várias (Redis, MongoDB, Docker, etcd, kubelet, Memcached) não estão nas 1000 portas mais
comuns.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass

RULE_PREFIX = "servico-exposto-"


@dataclass(frozen=True, slots=True)
class ExposedService:
    key: str
    name: str
    ports: tuple[int, ...]
    services: re.Pattern[str]  # aplicado ao nome do serviço do nmap; no produto conta a chave
    tier: str
    why: str

    @property
    def rule(self) -> str:
        return RULE_PREFIX + self.key


def _s(*fields: str | tuple[int, ...]) -> ExposedService:
    """Atalho do catálogo: (chave, nome, portas, regex do serviço, nível, motivo)."""
    key, name, ports, services, tier, why = fields
    if not isinstance(ports, tuple) or not isinstance(services, str):
        raise TypeError(key)
    return ExposedService(
        str(key), str(name), ports, re.compile(services, re.IGNORECASE), str(tier), str(why)
    )


CATALOG: tuple[ExposedService, ...] = (
    _s(
        "docker",
        "API do Docker",
        (2375, 2376, 4243),
        r"^docker$",
        "P1",
        "Quem chega à API do Docker cria contentores privilegiados: é controlo total da máquina.",
    ),
    _s(
        "etcd",
        "etcd",
        (2379, 2380),
        r"^etcd",
        "P1",
        "O etcd guarda o estado do Kubernetes, incluindo os segredos.",
    ),
    _s(
        "kubelet",
        "kubelet do Kubernetes",
        (10250, 10255),
        r"^kubelet$",
        "P1",
        "O kubelet executa comandos nos contentores do nó.",
    ),
    _s(
        "redis",
        "Redis",
        (6379,),
        r"^redis$",
        "P1",
        "Redis exposto é usado para escrever chaves SSH e cron e tomar a máquina.",
    ),
    _s(
        "mongodb",
        "MongoDB",
        (27017, 27018),
        r"^mongod",
        "P1",
        'Bases de dados MongoDB expostas são apagadas e "resgatadas" em massa.',
    ),
    _s(
        "elasticsearch",
        "Elasticsearch",
        (9200, 9300),
        r"elasticsearch",
        "P1",
        "Índices do Elasticsearch expostos são a origem de muitas fugas de dados.",
    ),
    _s(
        "memcached",
        "Memcached",
        (11211,),
        r"^memcache",
        "P2",
        "Memcached exposto lê e apaga a cache e serve para ataques de amplificação.",
    ),
    _s(
        "couchdb",
        "CouchDB",
        (5984,),
        r"^couchdb$",
        "P2",
        "CouchDB exposto tem histórico de execução remota de código.",
    ),
    _s(
        "rdp",
        "Ambiente de trabalho remoto (RDP)",
        (3389,),
        r"^ms-wbt-server$",
        "P2",
        "RDP na Internet é a entrada mais comum de ransomware (força bruta e falhas).",
    ),
    _s(
        "smb",
        "Partilha de ficheiros Windows (SMB)",
        (445, 139),
        r"^(microsoft-ds|netbios-ssn)$",
        "P2",
        "SMB na Internet esteve na origem do WannaCry e do NotPetya.",
    ),
    _s(
        "vnc",
        "VNC",
        (5900, 5901),
        r"^vnc",
        "P2",
        "VNC dá o ecrã da máquina; muitas instalações têm palavra-passe fraca ou nenhuma.",
    ),
    _s(
        "telnet",
        "Telnet",
        (23,),
        r"^telnet$",
        "P2",
        "Telnet envia a palavra-passe em claro e é alvo constante de botnets.",
    ),
    _s(
        "winrm",
        "WinRM",
        (5985, 5986),
        r"^wsman",
        "P2",
        "WinRM permite administrar o Windows à distância.",
    ),
    _s(
        "mysql",
        "MySQL/MariaDB",
        (3306,),
        r"^mysql$",
        "P2",
        "Uma base de dados exposta fica sujeita a força bruta e a falhas do servidor.",
    ),
    _s(
        "postgresql",
        "PostgreSQL",
        (5432,),
        r"^postgresql$",
        "P2",
        "Uma base de dados exposta fica sujeita a força bruta e a falhas do servidor.",
    ),
    _s(
        "mssql",
        "Microsoft SQL Server",
        (1433,),
        r"^ms-sql",
        "P2",
        "Uma base de dados exposta fica sujeita a força bruta e a falhas do servidor.",
    ),
    _s(
        "oracle",
        "Oracle Database",
        (1521,),
        r"^oracle",
        "P2",
        "Uma base de dados exposta fica sujeita a força bruta e a falhas do servidor.",
    ),
    _s(
        "rabbitmq",
        "RabbitMQ",
        (5672, 15672),
        r"^amqp",
        "P3",
        "A fila de mensagens exposta permite ler e injetar mensagens com credenciais fracas.",
    ),
    _s("ftp", "FTP", (21,), r"^ftp$", "P3", "FTP envia credenciais e ficheiros em claro."),
)

# Pontuação dentro do nível (0-100), como as outras regras sem CVE; sem confirmação do
# serviço (só a porta) o processador tira 10.
SCORE = {"P1": 85, "P2": 65, "P3": 45}

BY_RULE = {s.rule: s for s in CATALOG}
EXTRA_PORTS = tuple(sorted({p for s in CATALOG for p in s.ports}))


@dataclass(frozen=True, slots=True)
class Found:
    service: ExposedService
    identified: bool  # o nmap reconheceu o serviço (não só a porta)


# Nomes que não dizem que serviço é: aí conta a porta. As APIs do Docker, do etcd, do
# kubelet e do Elasticsearch falam HTTP, e o nmap muitas vezes só diz "http".
_GENERIC = frozenset(
    {
        "",
        "unknown",
        "tcpwrapped",
        "http",
        "https",
        "ssl/http",
        "ssl/https",
        "ssl/unknown",
        "http-proxy",
        "http-alt",
    }
)


def classify(port: int, nmap_service: str, product: str = "") -> Found | None:
    """O serviço pelo nome (e produto) que o nmap lhe deu; sem nome útil, pela porta."""
    name = nmap_service.strip().lower()[:64]
    prod = product.strip().lower()[:128]
    for s in CATALOG:
        if s.services.search(name) or (prod and s.key in prod):
            return Found(s, identified=True)
    if name in _GENERIC:
        for s in CATALOG:
            if port in s.ports:
                return Found(s, identified=False)
    return None


def rationale(found: Found, port: int, product: str) -> list[str]:
    s = found.service
    how = (
        f"o nmap identificou {s.name}" + (f" ({product[:80]})" if product else "")
        if found.identified
        else f"a porta {port} é a habitual de {s.name}; o nmap não confirmou o serviço"
    )
    return [
        f"{s.name} acessível a partir da Internet na porta {port}: {how}.",
        s.why,
        "O Perímetro não tentou autenticar-se nem ler dados.",
    ]


def dedup_key(org: uuid.UUID, hostname: str, ip: str, port: int, key: str) -> str:
    raw = "|".join(map(str, (org, hostname, ip, port, RULE_PREFIX, key)))
    return hashlib.sha256(raw.encode()).hexdigest()
