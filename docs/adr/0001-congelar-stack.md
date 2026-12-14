# ADR 0001: Congelar a stack tecnológica

- Estado: Aceite (14/12/2026)

## Contexto
Três revisões externas confirmaram a stack (Python/FastAPI, Celery/Redis, PostgreSQL,
React/TypeScript, ProjectDiscovery + Nmap, Docker, Caddy, nftables). Acrescentar
tecnologias (Kubernetes, microsserviços, filas alternativas) aumentaria a superfície de
ataque e o custo de manutenção para uma equipa pequena, sem reduzir risco.

## Decisão
A stack fica congelada até à v1.0. Uma tecnologia nova só entra com uma ADR que mostre
o risco que reduz e o custo que acrescenta.

## Consequências
A qualidade passa a depender da implementação e da prova dos controlos (testes), não da
escolha de ferramentas. Ferramentas redundantes (Grype a par do Trivy, Checkov para um
único ficheiro Compose) ficam de fora.
