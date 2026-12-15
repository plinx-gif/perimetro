# Perímetro

Gestão da superfície de ataque externa (EASM) open-source para PME. Descobre os ativos
expostos de um domínio verificado, identifica serviços e versões e prioriza o que corrigir
primeiro com base em exploração real (CISA KEV), probabilidade de exploração (FIRST EPSS)
e gravidade (CVSS).

> Estado: **fase 1d em curso.** Stack completa no Compose com scan real ponta a ponta
> pela API (testado no CI contra um laboratório). Ainda sem interface web, sem
> exportação e sem proxy TLS. Use apenas contra domínios que controla e com autorização
> do titular.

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
src/perimetro/api/           API FastAPI: OIDC com MFA, RBAC, domínios, scans, achados
src/perimetro/orchestrator/  fila de scans, planeamento (DNS, FCrDNS, wildcard), envio
src/perimetro/processor/     resultados validados contra o plano, gravados com prioridade
src/perimetro/reports/       exportação CSV e relatório PDF, sem rede (ADR 0012)
src/perimetro/bff/           login OIDC (código + PKCE), sessões cifradas e proxy da API
web/                         painel React + TypeScript estrito (sem tokens no browser)
src/perimetro/worker/        execução dos passos com revalidação DNS e revogação
src/perimetro/egress/        controlador nftables (allowlist por plano, 24 h por IP)
src/perimetro/scanners/      comandos, runner isolado, parsers nmap/httpx/nuclei
src/perimetro/intel/         feeds KEV/EPSS validados e motor de priorização
deploy/                      Compose endurecido, Dockerfiles, nftables, Unbound, ACL do
                             broker, laboratório e testes com contentores reais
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
sudo env "PATH=$PATH" bash deploy/tests/lab_scan.sh        # scan real ao laboratório
sudo env "PATH=$PATH" bash deploy/tests/lab_api_e2e.sh     # stack completa pela API
```

## Instalação (auto-alojada)

```bash
sudo bash deploy/scripts/host_prereqs.sh                 # br_netfilter (obrigatório)
sudo python3 deploy/scripts/init_secrets.py secrets      # segredos 0600/0640 por serviço
sudo nft -f deploy/nftables/scan-egress.nft              # egress da zona de scan
export PERIMETRO_OIDC_ISSUER=https://idp.exemplo.pt/realms/perimetro
export PERIMETRO_OIDC_JWKS_URL=$PERIMETRO_OIDC_ISSUER/protocol/openid-connect/certs
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml run --rm --entrypoint python processor \
  -I -m perimetro.db.cli create-org "Empresa" "$PERIMETRO_OIDC_ISSUER" "<sub do admin>"
```

## Licença

AGPL-3.0-only. Ver [LICENSE](LICENSE) e [SECURITY.md](SECURITY.md).
