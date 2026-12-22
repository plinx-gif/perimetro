# Perímetro

Plataforma open-source de gestão da superfície de ataque externa (EASM), pensada para
PME. Dado um domínio que a empresa controla, o Perímetro descobre o que está exposto na
Internet (subdomínios, IP, portas, serviços web), procura vulnerabilidades conhecidas e
ordena o que corrigir primeiro.

A ordem não depende só da nota CVSS. Primeiro vem o que já está a ser explorado
(catálogo KEV da CISA), depois a probabilidade de exploração (EPSS da FIRST) e só no fim
a gravidade. Cada achado traz uma explicação curta do porquê da prioridade.

> Estado: versão 1.4 (fases 1 a 6 concluídas). Use o Perímetro apenas em domínios seus
> ou com autorização escrita do titular.

## Como funciona

1. O utilizador regista um domínio e publica um registo TXT com um valor gerado pelo
   Perímetro. Enquanto o TXT não for confirmado, não há scans.
2. O orquestrador resolve os nomes e decide o que pode ser testado. Um IP só é testado
   ativamente se o PTR confirmar o domínio ou se o bloco tiver sido declarado. Serviços
   partilhados (CDN, alojamento partilhado) ficam de fora.
3. O orquestrador gera um plano de execução assinado com Ed25519. Os workers só têm a
   chave pública e recusam qualquer plano alterado, expirado ou repetido.
4. Os workers (nmap, httpx e nuclei) correm em contentores sem privilégios. A saída de
   rede é controlada por nftables: cada worker só chega aos IP que o plano aceite
   atribui às suas ferramentas, e só enquanto o plano for válido.
5. O processador valida os resultados contra o plano, guarda-os na base de dados e
   calcula a prioridade.
6. O utilizador vê os resultados no painel web, com o que mudou desde o scan anterior
   (novo, reaberto, corrigido), e pode exportar CSV e três relatórios em PDF:
   executivo, técnico e da superfície de ataque.
7. Os scans podem ser agendados (diário, semanal ou mensal) e os problemas novos geram
   alertas por email ou webhook assinado.
8. O serviço intel descarrega o KEV e o EPSS a cada 6 horas e reavalia o que já se
   conhece, sem scan novo. Firewalls, VPN, Exchange e outro equipamento de borda
   identificados nos scans são cruzados com o KEV pelo produto: quando a CISA acrescenta
   uma CVE desse produto, o achado passa a P1 e o alerta sai no mesmo dia (ADR 0033).
9. Em cada scan, o orquestrador lê também o DNS público do domínio: SPF, DMARC, DKIM,
   MTA-STS, DNSSEC, CAA e CNAME esquecidos que permitem tomar um subdomínio. Ficam como
   achados do domínio, com a correção concreta (ADR 0034).
10. O jsscan lê o JavaScript e os source maps do próprio site à procura de chaves de API
    (Stripe, AWS, GitHub, Slack e outras). O valor nunca sai do worker e nunca é testado
    no fornecedor: o achado mostra só onde está e uma amostra (ADR 0035).
11. Quando um site está atrás de um CDN ou WAF (Cloudflare, Sucuri, Imperva...) e outro
    nome do domínio serve o mesmo site diretamente, a origem fica marcada como exposta:
    quem lá chegar contorna a proteção (ADR 0036).
12. Cada achado indica os controlos da ISO/IEC 27001:2022 (Anexo A) e as medidas do NIS2
    (DL 125/2025) que põe em causa, no CSV, na API e no relatório executivo (ADR 0037).
13. Depois de corrigir, o cliente re-testa só aquele achado e vê "corrigido", "continua"
    ou "inconclusivo" no próprio achado (ADR 0038). Cada achado tem prazo pela
    prioridade (P1 3 dias, P2 7, P3 30, P4 90) e cada canal de alerta recebe um resumo
    mensal (ADR 0039).
14. Domínios parecidos com o do cliente já registados (só DNS) e contas do domínio em
    fugas de dados, pelo Have I Been Pwned, sem guardar emails (ADR 0040).
15. A zona de scan fala IPv4 e IPv6 com as mesmas regras (ADR 0042).
16. Cada ativo tem criticidade e dono, que pesam na prioridade. Um risco aceite tem
    justificação, aprovador e data de fim, e volta a abrir quando expira (ADR 0045).
17. Cada achado traz a correção pronta a copiar para Caddy, nginx, Apache ou DNS, e
    cada canal recebe um resumo semanal com as três ações mais úteis (ADR 0046).
18. Avisa antes de o domínio ou o certificado expirarem e quando o software está em fim
    de vida (ADR 0047). Reporta bases de dados, filas, APIs de orquestração e acessos
    remotos abertos à Internet (ADR 0049).

## Segurança

O Perímetro é uma ferramenta que faz scans a terceiros, por isso o desenho parte do
princípio de que alguma peça pode ser comprometida e limita o estrago:

- Nenhum scanner escolhe o próprio alvo. Um worker comprometido não consegue chegar à
  base de dados, à API nem a IP fora do plano (testado no CI com contentores reais).
- Cada organização só vê os seus dados. O PostgreSQL aplica Row Level Security forçada e
  as provas recolhidas são cifradas com uma chave por organização (AES-GCM). A chave
  que protege essas chaves pode ficar no OpenBao ou no Vault, sem nunca sair do KMS
  (ADR 0041).
- O login é feito por OIDC com MFA obrigatório. O browser nunca recebe tokens: o BFF
  guarda-os cifrados e o painel usa apenas um cookie de sessão `__Host-` com
  `SameSite=Strict`.
- O Caddy é o único serviço exposto. Aplica HSTS, uma CSP estrita com Trusted Types e
  os restantes cabeçalhos de segurança, também nas páginas de erro. O BFF limita o
  ritmo de pedidos por IP, por sessão e no login.
- Os workers podem correr no gVisor (opcional), que põe um kernel em espaço de
  utilizador entre as ferramentas de scan e o kernel do anfitrião.
- Cada versão sai com SBOM CycloneDX das imagens e do painel, e as imagens são
  assinadas com cosign, com a chave do projeto e sem chave (Sigstore, com registo
  público no Rekor). A verificação está em [docs/operacao.md](docs/operacao.md).
- O CI corre testes unitários e de integração, análise estática (ruff, mypy, bandit,
  Semgrep, CodeQL), procura de segredos (gitleaks), auditoria de dependências, Trivy às
  imagens e o ZAP (passivo ao painel e ativo e autenticado à API). Também ataca o
  laboratório em cada push: fuzzing da API e dos parsers, tokens forjados, troca de
  organização, sqlmap, ffuf, nuclei, testssl.sh, CIS Docker Benchmark e OpenSSF
  Scorecard.
- Para um pentest feito por terceiros há um laboratório pronto, com contas e regras:
  [docs/pentest.md](docs/pentest.md).

Nada disto torna o sistema imune a ataques. Os riscos que ficam por resolver estão
descritos no [modelo de ameaças](docs/threat-model.md) e em cada ADR.

## Tecnologia

| Parte | Escolha |
| --- | --- |
| API, orquestrador, processador, BFF | Python 3.13 nas imagens (3.12 ou superior), FastAPI, Pydantic |
| Base de dados | PostgreSQL 16 com RLS forçada |
| Fila da zona de scan | Redis 8 com ACL por papel |
| Scanners | nmap (`-sT`), httpx e nuclei, com versões e digests fixos |
| Rede da zona de scan | nftables e Unbound |
| Painel | React 19 e TypeScript estrito, servido pelo Caddy |
| Identidade | Qualquer IdP OIDC com MFA (ex.: Keycloak ou Entra ID) |

## Estrutura do repositório

```
src/perimetro/core/          verificação TXT, política de rede, plano assinado, cifra
src/perimetro/db/            migrações, papéis e RLS
src/perimetro/api/           API (OIDC, RBAC, domínios, scans, achados, exportação)
src/perimetro/bff/           login OIDC com PKCE, sessões cifradas e proxy da API
src/perimetro/orchestrator/  planeamento dos scans
src/perimetro/worker/        execução dos passos do plano
src/perimetro/egress/        controlador de nftables da zona de scan
src/perimetro/scanners/      comandos e parsers do nmap, httpx e nuclei
src/perimetro/processor/     validação e gravação dos resultados
src/perimetro/intel/         feeds KEV e EPSS, equipamento de borda, prioridade e reavaliação
src/perimetro/reports/       exportação CSV e PDF
web/                         painel React
deploy/                      Compose, Dockerfiles, Caddy, nftables, laboratório e testes
docs/                        modelo de ameaças, ADR, ASVS, fases, laboratório, IdP
```

## Desenvolvimento

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
mypy
bandit -c pyproject.toml -r src

# Testes contra PostgreSQL real (sem esta variável, são saltados):
export PERIMETRO_TEST_ADMIN_DSN="host=localhost user=postgres password=... dbname=postgres"

# Painel
cd web && npm ci && npm run lint && npm run typecheck && npm test && npm run build

# Ver o painel e os PDF com dados fictícios, sem base de dados (depois do build):
node tools/painel-preview/servidor.mjs        # http://127.0.0.1:8787/?volume=normal
python tools/painel-preview/relatorios.py /tmp/pdf normal
```

Os testes com contentores reais precisam de root, Docker e nftables:

```bash
sudo env "PATH=$PATH" bash deploy/tests/compromised_worker.sh  # worker comprometido
sudo env "PATH=$PATH" bash deploy/tests/lab_scan.sh            # scan real ao laboratório
sudo env "PATH=$PATH" bash deploy/tests/lab_api_e2e.sh         # stack completa, login e ZAP
```

O laboratório está explicado em [docs/laboratorio.md](docs/laboratorio.md). Backups, reposição e rotação da KEK estão em [docs/operacao.md](docs/operacao.md).

## Instalação (auto-alojada)

Num servidor Linux com Docker, com um nome DNS a apontar para ele:

```bash
sudo deploy/scripts/instalar.sh --site perimetro.empresa.pt --email ti@empresa.pt
```

O instalador gera os segredos, arranca tudo com um Keycloak incluído (OTP obrigatório) e
cria o primeiro administrador. O painel abre num assistente que leva do domínio ao
primeiro relatório. Detalhes, tempos e o que o modo simples deixa de fora em
[docs/instalacao-rapida.md](docs/instalacao-rapida.md).

<details>
<summary>Instalação manual, com um IdP próprio</summary>

É preciso um IdP OIDC com MFA e um cliente confidencial para o painel. A configuração de
referência para Keycloak está em [docs/idp.md](docs/idp.md).

```bash
sudo bash deploy/scripts/host_prereqs.sh             # ativa o br_netfilter
sudo python3 deploy/scripts/init_secrets.py secrets  # gera os segredos, um por serviço
# Substituir secrets/oidc_client_secret.txt pelo segredo do cliente criado no IdP.
sudo nft -f deploy/nftables/scan-egress.nft          # regras de saída da zona de scan

export PERIMETRO_SITE=perimetro.exemplo.pt
export PERIMETRO_PUBLIC_ORIGIN=https://perimetro.exemplo.pt
export PERIMETRO_ACME_EMAIL=seguranca@exemplo.pt
export PERIMETRO_OIDC_ISSUER=https://idp.exemplo.pt/realms/perimetro
export PERIMETRO_OIDC_JWKS_URL=$PERIMETRO_OIDC_ISSUER/protocol/openid-connect/certs
export PERIMETRO_OIDC_CLIENT_ID=perimetro-painel
docker compose -f deploy/compose.yaml up -d --build

# Criar a primeira organização e o seu administrador (sub do utilizador no IdP):
docker compose -f deploy/compose.yaml run --rm --entrypoint python processor \
  -I -m perimetro.db.cli create-org "Empresa" "$PERIMETRO_OIDC_ISSUER" "<sub>"
# Acrescentar membros (admin, analyst ou viewer) com o id que o comando anterior imprime:
docker compose -f deploy/compose.yaml run --rm --entrypoint python processor \
  -I -m perimetro.db.cli add-member "<org_id>" "$PERIMETRO_OIDC_ISSUER" "<sub>" viewer
```

</details>

## Documentação

- [Instalação rápida](docs/instalacao-rapida.md)
- [Plano de fases](docs/fases.md)
- [Modelo de ameaças](docs/threat-model.md)
- [Decisões de arquitetura (ADR)](docs/adr/README.md)
- [Pentest externo: âmbito, regras e laboratório](docs/pentest.md)
- [Shannon contra o laboratório, com modelo local](docs/shannon.md)
- [ARTEX contra o laboratório (black-box), com modelo local](docs/artex.md)
- [ARTEX: guia do zero para o dia seguinte](docs/artex-amanha.md)
- [Linux Mint limpo para testes com o Shannon e o ARTEX](docs/mint.md)
- [Matriz OWASP ASVS 5.0 nível 2](docs/asvs-l2.md)

## Licença

AGPL-3.0-only. Ver [LICENSE](LICENSE). Para reportar vulnerabilidades, ver
[SECURITY.md](SECURITY.md).
