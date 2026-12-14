# Perímetro

Gestão da superfície de ataque externa (EASM) open-source para PME. Descobre os ativos
expostos de um domínio verificado, identifica serviços e versões e prioriza o que corrigir
primeiro com base em exploração real (CISA KEV), probabilidade de exploração (FIRST EPSS)
e gravidade (CVSS).

> Estado: **fases 1a a 1c concluídas** (núcleo de segurança, dados e API, zona de scan).
> Ainda sem binários das ferramentas nas imagens, sem interface e sem relatórios (fase
> 1d). Use apenas contra domínios que controla e com autorização do titular.

## Princípios

- **Só domínios verificados.** Um registo TXT prova o controlo do DNS; os testes ativos
  exigem ainda prova de que o IP é do cliente (PTR confirmado ou bloco declarado).
- **Nenhum scanner decide o próprio alvo.** O Orquestrador gera um plano de execução
  assinado (Ed25519, validade máxima de 2 h, nonce contra replay). Os workers só têm a
  chave pública.
- **Sem privilégios.** Nmap em connect scan (`-sT`): nenhum contentor precisa de
  `NET_RAW`. Binários com origem fixada por digest (ADR 0010), executados sem shell,
  com ambiente vazio e timeouts rígidos.
- **A saída dos alvos é não confiável.** XML com DTD proibido, texto sem controlos ANSI
  nem bidi, CSV protegido contra injeção de fórmulas, resultados fora do plano recusados.
- **Prioridade explicável.** Escalões por regras (KEV nunca desce de P1) e uma justificação
  em linguagem simples para cada achado.

## Estrutura

```
src/perimetro/core/          domínio, verificação TXT, política de rede, plano assinado,
                             cifra por tenant, sanitização, registos JSON, filas
src/perimetro/db/            migrações, papéis, RLS forçada, sessão por tenant
src/perimetro/api/           API FastAPI: OIDC com MFA, RBAC, domínios
src/perimetro/orchestrator/  planeamento (DNS, FCrDNS, wildcard) e envio dos planos
src/perimetro/worker/        execução dos passos com revalidação DNS e revogação
src/perimetro/egress/        controlador nftables (allowlist por plano, 24 h por IP)
src/perimetro/scanners/      construção de comandos, runner isolado, parser do Nmap
src/perimetro/intel/         feeds KEV/EPSS validados e motor de priorização
deploy/                      Compose endurecido, Dockerfiles, nftables, Unbound, ACL do
                             broker, teste de worker comprometido
docs/                        modelo de ameaças, ADR, matriz ASVS L2, plano de fases
```

## Desenvolvimento

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                      # testes
ruff check . && ruff format --check .
mypy                        # tipagem estrita
bandit -c pyproject.toml -r src
pip-audit

# Testes de BD e do broker contra serviços reais (saltados sem estas variáveis):
export PERIMETRO_TEST_ADMIN_DSN="host=localhost user=postgres password=... dbname=postgres"
# Zona de scan em contentores reais (root, Docker e nftables):
sudo env "PATH=$PATH" bash deploy/tests/compromised_worker.sh
```

## Licença

AGPL-3.0-only. Ver [LICENSE](LICENSE) e [SECURITY.md](SECURITY.md).
