# Plano de desenvolvimento por fases

Cada fase só termina quando passa o seu portão: testes verdes, CI verde (ruff, mypy
estrito, bandit, Semgrep, CodeQL, gitleaks, pip-audit) e revisão de código.

| Fase | Conteúdo | Portão | Estado |
| --- | --- | --- | --- |
| 0 | Repositório, licença AGPL-3.0, SECURITY.md, CI com Actions fixadas por SHA, lockfiles com hashes, pre-commit | CI verde no primeiro push | Feita |
| 1a | Núcleo de segurança: domínio e PSL, verificação TXT, política de rede de 3 estados, plano assinado Ed25519 com key_id e parâmetros com tetos, construção de comandos, validação de URL, runner isolado, parser Nmap, sanitização, feeds KEV/EPSS, priorização | 204 testes, cobertura dos vetores da revisão red team | Feita |
| 1b | Modelo de dados canónico, migrações, PostgreSQL com FORCE RLS e dois papéis, API FastAPI com OIDC e RBAC, testes de isolamento com dois tenants | 259 testes; IDOR, RBAC, autenticação e pool concorrente contra PostgreSQL real no CI | Feita |
| 1c | Orquestrador, broker de scan com ACL por papel, workers por função em contentores endurecidos, controlador de egress, resolver endurecido | Worker comprometido em contentores reais no CI (38 tentativas bloqueadas e visíveis nos contadores nftables), caos DNS, ponta a ponta | Feita |
| 1d | Ferramentas nos workers (versões e digests fixos), laboratório Docker, processador, stack completa no Compose, exportação CSV e PDF sem rede, BFF com OIDC e PKCE, painel React, Caddy com TLS | ZAP passivo ao painel e ativo e autenticado à API sem avisos por rever; login, CSRF e IDOR testados ponta a ponta | Feita |
| 2 | Diferenças entre scans, agendamento, alertas, TLS e cabeçalhos, relatórios executivos, retenção e backups | v1.0 com SBOM e imagens assinadas | Em curso (plano abaixo) |

## Fase 2, passo a passo

Cada passo fecha com testes, CI e CodeQL verdes e uma revisão curta. A fase fecha com
uma revisão completa e a versão 1.0.

| Passo | Conteúdo | Como se prova |
| --- | --- | --- |
| 2.1 | Diferenças entre scans: cada achado regista em que scans foi visto; no fim de um scan bem-sucedido, o que deixou de aparecer passa a corrigido e o que volta passa a reaberto. Só se conclui "corrigido" para alvos que o nuclei analisou mesmo nesse scan. API e painel mostram o que mudou | Testes do processador; ponta a ponta no laboratório com o alvo corrigido entre dois scans |
| 2.2 | Agendamento por domínio (diário, semanal ou mensal), no orquestrador, dentro do limite diário de scans | Testes com relógio controlado; sem scans duplicados com dois orquestradores |
| 2.3 | TLS e cabeçalhos HTTP como achados (certificado a expirar ou expirado, versões antigas de TLS, HSTS e CSP em falta), a partir da saída do httpx | Testes dos parsers; achados reais no laboratório |
| 2.4 | Alertas por email (SMTP) e webhook assinado (HMAC). O serviço de alertas fica numa rede própria, valida o destino contra redes internas, não segue redirecionamentos e fixa o IP resolvido | Testes de SSRF (IP privados, rebinding, redirecionamentos); ponta a ponta com um recetor no laboratório |
| 2.5 | Relatório executivo em PDF: resumo por prioridade, evolução entre scans e as 10 ações principais | Testes do PDF (sem rede, injeção) |
| 2.5b | Identidade visual dos relatórios e do painel: IBM Plex Sans e JetBrains Mono (OFL, hash fixado), cores por prioridade, sem HTML no gerador (ADR 0022) | Testes de injeção com a gramática de operadores; fontes embutidas iguais às fixadas; pdffonts no CI |
| 2.6 | Retenção (90 dias para provas e resultados brutos), rotação da KEK e backups cifrados com teste de reposição | Testes de BD; reposição real no CI |
| 2.7 | Egress por worker (`ip saddr . ip daddr`) e revisão do endurecimento | Teste de worker comprometido alargado |
| 2.8 | Versão 1.0: SBOM (CycloneDX) das imagens e do painel, imagens assinadas e notas de versão | Verificação da assinatura e do SBOM no CI |

## Rastreabilidade das 8 lacunas da revisão red team

| Lacuna | Controlo | Teste de regressão |
| --- | --- | --- |
| TXT a autorizar scans ao IP de uma vítima | `netpolicy.decide`: IP só ACTIVE com bloco declarado ou PTR confirmado | `test_netpolicy.py::test_txt_does_not_authorize_victim_ip` |
| Infraestrutura partilhada analisada | Sufixos CNAME e redes partilhadas dão PASSIVE | `test_shared_cname_never_active`, `test_shared_network_never_active` |
| Verificação de sufixos públicos | PSL com `accept_unknown=False` | `test_domain.py::test_scope_rejects_public_suffix_and_unknown_tld` |
| SSRF por redirect para rede interna | nftables com bloqueio estático e allowlist por plano; httpx sem redirects | `deploy/tests/compromised_worker.sh` (CI, contentores reais) |
| interactsh público | `-no-interactsh` fixo no comando | `test_commands.py::test_nuclei_hardened_flags` |
| Redis partilhado com a zona de scan | Plano Ed25519 só com chave pública nos workers; broker de scan separado com ACL por papel (ADR 0009) | `test_manifest.py`, `test_broker_acl.py`, sonda no CI |
| SSRF no gerador de PDF | Escritor de PDF próprio, sem HTML nem URLs, fontes fixadas por hash (ADR 0012, 0022) | `tests/test_reports.py` (sem rede, só imports permitidos) |
| Base de dados como lista de alvos | Cifra de envelope por tenant das provas (ADR 0008); metadados em claro documentados como risco residual | `tests/test_crypto.py::test_evidence_is_not_stored_in_clear` |
