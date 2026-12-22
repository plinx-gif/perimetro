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
| 2 | Diferenças entre scans, agendamento, alertas, TLS e cabeçalhos, relatórios executivos, retenção e backups | v1.0 com SBOM e imagens assinadas | Feita (v1.0.0) |
| 3 | Validação adversarial com ferramentas abertas e fecho de riscos residuais | v1.1 sem achados por rever e pacote para pentest externo | Feita (v1.1.0) |
| 4 | Ver mais e melhor (nível 2): KEV e EPSS em produção, DNS e email, segredos expostos, proteção à frente do site, ISO 27001 e NIS2 | v1.2 com cada verificação provada no laboratório | Feita (v1.2.0) |
| 5 | Operar como serviço (nível 3): re-teste de um achado, prazos e relatório mensal, domínios parecidos e credenciais vazadas, KEK num KMS, IPv6, assinatura sem chave e pentest externo | v1.3 com cada passo provado no laboratório | Feita (v1.3.0) |
| 6 | Do retrato ao filme (revisão externa de 17/12): instalação rápida, contexto do ativo e aceitação de risco, correção pronta e resumo semanal, expiração e fim de vida, corpus de regressão, serviços não-HTTP, fila durável e break-glass | v1.4 com cada passo provado | Feita (v1.4.0) |
| 7 | Ler e decidir depressa: painel e relatórios redesenhados, análise do achado com prova técnica, conformidade e apresentação do projeto | v1.5 com o painel validado em acessibilidade e no laboratório | Publicada (v1.5.0; correções na v1.5.1) |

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
| 2.5b | Identidade visual dos relatórios e do painel: IBM Plex Sans e JetBrains Mono (OFL, hash fixado), cores por prioridade, sem HTML no gerador (ADR 0022; revista pela ADR 0032: família Plex completa, paleta validada, marca e gráficos) | Testes de injeção com a gramática de operadores; fontes embutidas iguais às fixadas; pdffonts no CI |
| 2.6 | Retenção (90 dias para provas e resultados brutos), rotação da KEK e backups cifrados com teste de reposição | Testes de BD; reposição real no CI |
| 2.7 | Egress por worker (`ip saddr . ip daddr`) e revisão do endurecimento | Teste de worker comprometido alargado |
| 2.8 | Versão 1.0: SBOM (CycloneDX) das imagens e do painel, imagens assinadas e notas de versão | Verificação da assinatura e do SBOM no CI |

## Fase 3, passo a passo

Objetivo: atacar o Perímetro com as mesmas ferramentas abertas que um atacante usaria,
de forma automática e repetível no CI, e fechar os riscos residuais que ainda se podem
fechar. Não substitui um pentest feito por terceiros (passo 3.6).

| Passo | Conteúdo | Como se prova |
| --- | --- | --- |
| 3.1 | Fuzzing da API pela especificação OpenAPI (Schemathesis): pedidos gerados a partir do esquema, com e sem sessão, e com a sessão de outra organização | Feito (ADR 0024). Encontrou 422 a anónimos antes da autenticação e um contrato incompleto; ambos corrigidos, com teste de regressão |
| 3.2 | Fuzzing dos parsers e leitores (XML do nmap, JSONL do httpx e do nuclei, mensagens das filas, leitor TrueType, CSV e PDF) com Hypothesis | Feito (ADR 0025). Encontrou mensagens aninhadas e tipos inesperados que derrubavam serviços; corrigido, com testes de regressão |
| 3.3 | Auditoria de configuração: testssl.sh ao Caddy, CIS Docker Benchmark (docker-bench-security) aos contentores, OpenSSF Scorecard e OSV-Scanner ao repositório | Feito (ADR 0026). TLS com nota A+; pip retirado das imagens, limites de CPU e healthchecks acrescentados; exceções justificadas por escrito |
| 3.4 | Ataques dirigidos no laboratório: tokens forjados, troca de organização, sqlmap à API, ffuf e nuclei ao painel | Feito (ADR 0027). Nenhuma falha de segurança; dois ajustes ao Caddy (404 em caminhos ocultos e X-Permitted-Cross-Domain-Policies) |
| 3.5 | Riscos residuais: limite de pedidos por IP e por sessão no BFF; gVisor (runsc) como runtime opcional dos workers | Feito. Limite de pedidos (ADR 0028), com 429 provado no E2E; gVisor opcional (ADR 0029), worker comprometido 43/43 também com runsc no CI |
| 3.6 | Pacote para pentest externo: âmbito, regras de envolvimento, laboratório e contas de teste | Feito: `docs/pentest.md`, `deploy/lab/pentest.sh` (laboratório com login real no browser, contas admin, analyst, viewer, outra organização e sem MFA) e `db.cli add-member` |
| 3.7 | Versão 1.1 com tudo o que saiu desta fase | Revisão de fecho feita (modelo de ameaças, ASVS, README, notas em `docs/releases/v1.1.0.md`); Release assinada e verificada pelo workflow `release` |

## Fase 4, passo a passo (nível 2)

Objetivo: o Perímetro já se defende bem; agora tem de ver mais nos clientes. Tudo
continua dentro do que é uma ferramenta EASM: observar e avaliar, nunca ficar no caminho
do tráfego do cliente.

| Passo | Conteúdo | Como se prova |
| --- | --- | --- |
| 4.1 | KEV e EPSS em produção (serviço intel, papel próprio na BD), equipamento de borda cruzado com o KEV pelo produto, reavaliação sem scan e alerta no próprio dia | Feito (ADR 0033). Testes com PostgreSQL real (permissões, P1 e alerta sem scan, decisões de pessoas respeitadas) e E2E nos contentores reais |
| 4.2 | DNS e email: SPF, DMARC, DKIM (seletores conhecidos), MTA-STS, DNSSEC, CAA e subdomain takeover | Feito (ADR 0034). Testes com respostas DNS simuladas e com PostgreSQL real (novo, corrigido, reaberto, timeout não fecha) e E2E com o resolver do lab |
| 4.3 | Segredos expostos: chaves em JavaScript, source maps e buckets públicos, sem nunca testar as chaves | Feito (ADR 0035). Ferramenta jsscan no worker de vulnerabilidades; buckets de terceiros ficam de fora (infraestrutura partilhada). Testes com servidor local, BD real e E2E com chave falsa no lab |
| 4.4 | Proteção à frente do site: WAF e CDN detetados, origem acessível apesar do CDN | Feito (ADR 0036). httpx com -cdn e -hash; origem exposta inferida entre alvos do mesmo scan, sem pedidos novos. Testes puros, do parser e com BD real |
| 4.5 | Cada regra ligada à ISO/IEC 27001:2022 (Anexo A) e ao NIS2 (DL 125/2025) no relatório | Feito (ADR 0037). Colunas iso27001 e nis2 no CSV, GET /v1/orgs/{org}/compliance e secção no relatório executivo |

## Fase 5, passo a passo (nível 3)

Objetivo: o que falta para operar o Perímetro para vários clientes com confiança. Mesma
regra das fases anteriores: um passo, uma ADR, testes, CI e CodeQL verdes.

| Passo | Conteúdo | Como se prova |
| --- | --- | --- |
| 5.1 | Re-testar um achado só: um scan ao nome do achado, com as regras de qualquer scan, e o resultado (corrigido, continua, inconclusivo) no achado e no painel | Feito (ADR 0038). Testes com BD real (papéis, IDOR, limite diário, domínio verificado) e do painel |
| 5.2 | Prazos por prioridade visíveis (P1 3 dias, P2 7, P3 30, P4 90) e resumo mensal automático pelos canais de alerta | Feito (ADR 0039). Testes com BD real (prazos, reabertura, decisões de pessoas, fila idempotente por mês, isolamento), do CSV, do PDF e do painel |
| 5.3 | Domínios parecidos registados (typosquatting, só DNS) e contas em fugas de dados (Have I Been Pwned, com chave do operador) | Feito (ADR 0040). Testes com DNS simulado, respostas HIBP falsas e BD real; domínio parecido com MX na zona do lab |
| 5.4 | KEK fora do anfitrião: Transit do OpenBao ou do Vault (a chave nunca sai do KMS), passagem e rotação sem reescrever as provas | Feito (ADR 0041). Testes com Transit falso e BD real (passagem, rotação, KMS em baixo) e contra um OpenBao real no CI |
| 5.5 | IPv6 na zona de scan: resolução AAAA, política de rede e egress por família | Feito (ADR 0042). Pares de egress por família testados num nftables real; scan real a um alvo só IPv6 no lab; worker comprometido e intruso também em IPv6 (runc e runsc) |
| 5.6 | Assinatura das imagens sem chave (Sigstore, Rekor) agora que o repositório é público; pacote de pentest externo atualizado | Feito (ADR 0043). Identidade exata do workflow e Rekor obrigatório, verificados no próprio workflow de release; recusas testadas no CI; docs/pentest.md com a superfície do nível 3 |

## Fase 6, passo a passo (v1.4)

Objetivo: fechar as faltas reais apontadas pela revisão externa de 17/12/2026, depois de
confirmadas no código ([revisao-externa-v1.4.md](revisao-externa-v1.4.md)). Mesma regra:
um passo, uma ADR, testes, CI e CodeQL verdes.

| Passo | Conteúdo | Como se prova |
| --- | --- | --- |
| 6.1 | Instalação num comando, com IdP incluído (Keycloak com OTP obrigatório, em `/idp/` no mesmo nome) e assistente do primeiro scan no painel; KEK em ficheiro no modo simples, com o compromisso explicado | Feito (ADR 0044). Realm e instalador testados; Keycloak real no CI com login completo (troca de palavra-passe, OTP, token com `mfa`) |
| 6.2 | Criticidade e dono por ativo; aceitação de risco com justificação, aprovador e data de expiração, refletidas na prioridade | Feito (ADR 0045). Testes com BD real (papéis, expiração, imutabilidade, isolamento, CSV) e do painel |
| 6.3 | Comando de correção pronto por achado (Caddy, nginx, Apache, DNS) e resumo semanal com três ações | Feito (ADR 0046). Receitas validadas no CI com Caddy, nginx e Apache reais; testes do resumo com BD real |
| 6.4 | Expiração do domínio (RDAP) e do certificado com aviso antecipado; software em fim de vida (dados do endoflife.date, offline) | Feito (ADR 0047). Testes com respostas RDAP simuladas e BD real, catálogo regenerado no teste; E2E do lab espera o fim de vida |
| 6.5 | Corpus de regressão das deteções no CI; teste que falha se uma tabela não tiver RLS; templates do nuclei fixos por hash do conteúdo | Feito (ADR 0048). 8 casos no corpus (serviços e DNS); catálogo do PostgreSQL verificado; SHA-256 dos templates na build |
| 6.6 | Serviços não-HTTP que não deviam estar na Internet (Redis, MongoDB, Docker API, etcd, kubelet, Elasticsearch, RDP, SMB e afins) | Feito (ADR 0049). Catálogo de 19 serviços; portas do catálogo acrescentadas ao nmap; caso no corpus |
| 6.7 | Fila durável (mensagens só saem depois de tratadas; scans parados retomam) e break-glass da chave mestra com Shamir | Feito (ADR 0050). BLMOVE para lista em curso por consumidor; worker retoma o passo que reclamou; Shamir em GF(2^8) com ensaio pela linha de comandos |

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
