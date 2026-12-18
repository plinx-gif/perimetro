# Revisão externa de 17/12/2026, confrontada com o código

Uma revisão externa à v1.3.0 resumiu-se assim: "tens um retrato muito bem feito; falta-te
um filme, falta-te saber qual ativo importa, e falta-te demonstrar porque é que um achado
é verdadeiro". Antes de planear a v1.4 (fase 6 em [fases.md](fases.md)), cada ponto foi
confirmado no código da v1.3.0. Esta tabela é o registo dessa verificação.

Legenda: **existe** (com prova no código), **parcial** (existe uma parte), **falta**.

## O que a revisão dá como em falta e já existia

| Ponto da revisão | Estado | Onde está |
| --- | --- | --- |
| Diferenças entre scans (novo, corrigido, reaberto) | existe | ADR 0015; `processor/process.py`; `GET /v1/orgs/{org}/scans/{id}/changes` |
| Alertas de mudança por webhook e email | existe | ADR 0018; `notifier/` (HMAC, destino validado contra SSRF) |
| SSRF no próprio scanner: IP fixado, privados e 169.254.169.254 bloqueados, sem redirects, sem rebinding | existe | `core/netpolicy.py`, `deploy/nftables/scan-egress.nft`, `scanners/commands.py` (httpx sem redirects, IP fixado, nome só no `Host`); `deploy/tests/compromised_worker.sh` no CI |
| CSP sem inline no painel | existe | `deploy/caddy/Caddyfile` (`script-src 'self'`, Trusted Types); ESLint proíbe `dangerouslySetInnerHTML` |
| Teste de isolamento RLS com dois tenants no CI | existe | `tests/test_db_rls.py` (`two_orgs`), FORCE RLS em todas as tabelas de tenant |
| Plano assinado verificado pelo worker, com âmbito, parâmetros, validade e nonce contra replay | existe | `core/manifest.py` (validade máxima 2 h, `nonce` de uso único), `worker/execute.py` (nonce por plano e ferramenta) |
| gVisor por worker, contentores só de leitura, sem root | existe | ADR 0029, `deploy/compose.gvisor.yaml`, `deploy/compose.yaml` |
| Takeover confirmado (não só CNAME órfão) | existe | `dnscheck/checks.py::check_takeover`: só serviços em que NXDOMAIN basta (can-i-take-over-xyz) |
| MTA-STS, SPF, DMARC, DKIM, DNSSEC, CAA | existe | ADR 0034 |
| Source maps e chaves em JavaScript | existe | ADR 0035, `scanners/jsscan.py` |
| Segredos achados não ficam em claro | existe | `scanners/secrets.py`: só impressão digital (SHA-256) e amostra mascarada; provas cifradas por organização (ADR 0008) |
| TLS: expiração e protocolos antigos, HSTS | existe | ADR 0017, `scanners/web_checks.py` |
| Templates do nuclei fixos | existe | `deploy/docker/worker.Dockerfile`: tag e commit verificados na build |
| Redis com AOF | existe | `deploy/compose.yaml`: `--appendonly yes --appendfsync everysec` |
| KEK sem OpenBao | existe | por omissão a KEK é um ficheiro (`secrets/kek.b64`); o OpenBao é opcional (`compose.kms.yaml`, ADR 0041) |
| Auditoria só de acréscimo | existe | `audit_log` sem UPDATE nem DELETE para a aplicação (migração 0001) |
| Crypto-shredding | existe | DEK por organização; apagar a organização apaga a DEK (`tenant_keys ... ON DELETE CASCADE`) |
| ISO 27001 e NIS2 por achado | existe | ADR 0037 |

## Faltas reais, e o que entra na v1.4

| Ponto da revisão | Estado na v1.3.0 | Passo da v1.4 |
| --- | --- | --- |
| Tempo até ao primeiro relatório (> 30 min torna a infraestrutura um passivo) | falta: instalação manual com IdP externo, sem assistente | 6.1 |
| Criticidade e dono por ativo | falta: `asset_criticality` existe no motor de prioridade, mas fica sempre em 0,5 | 6.2 |
| Aceitação de risco com justificação, aprovador e expiração | falta: o estado `risco_aceite` existe na BD, mas não há forma de o usar nem prazo | 6.2 |
| Comando de correção pronto por achado | falta | 6.3 |
| Resumo semanal com três ações | parcial: há resumo mensal (ADR 0039) | 6.3 |
| Expiração de domínio (RDAP) | falta | 6.4 |
| Expiração de certificado | existe para o certificado servido (ADR 0017); falta aviso antecipado em escalões | 6.4 |
| Software em fim de vida | falta | 6.4 |
| Corpus de regressão das deteções no CI | falta: o E2E do laboratório prova o fluxo, não fixa o conjunto de achados esperado | 6.5 |
| Teste que falha se uma tabela nova não tiver RLS | falta: o teste com dois tenants cobre as tabelas conhecidas, não as futuras | 6.5 |
| Templates fixos por digest | parcial: commit verificado; falta o hash do conteúdo | 6.5 |
| Serviços não-HTTP perigosos (Redis, Mongo, Docker API, etcd, kubelet, Elasticsearch, RDP, SMB…) | parcial: o nmap vê a porta e o produto, mas não há regra que diga "isto não devia estar na internet" | 6.6 |
| Fila durável e scans retomáveis | parcial: AOF ligado, mas `BLPOP` perde a mensagem se o consumidor morrer a meio; um scan parado expira como falhado | 6.7 |
| Break-glass da chave mestra com Shamir | falta | 6.7 |

## Fica para depois (v1.5 ou mais tarde)

Browser headless, multi-resolver e visão dividida, Wayback, política como código, modo
offline completo, grafo de cadeias de ataque, calibração de EPSS/KEV com dados próprios,
registo de risco gerado e integrações de tickets. São pontos válidos, mas nenhum muda tanto
o valor para uma PME como os sete passos acima.
