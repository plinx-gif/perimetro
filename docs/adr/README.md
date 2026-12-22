# Architecture Decision Records

Cada decisão de arquitetura com impacto em segurança fica registada aqui, no formato
de Michael Nygard: contexto, decisão, consequências. Uma ADR aceite não se edita;
substitui-se por outra que a declare obsoleta.

| ADR | Decisão | Estado |
| --- | --- | --- |
| [0001](0001-congelar-stack.md) | Congelar a stack tecnológica | Aceite |
| [0002](0002-plano-assinado-ed25519.md) | Planos de execução assinados com Ed25519 e key_id | Aceite |
| [0003](0003-autorizacao-por-ativo.md) | Autorização por ativo em três estados | Aceite |
| [0004](0004-scanners-sem-privilegios.md) | Scanners sem NET_RAW e sem socket Docker | Aceite |
| [0005](0005-isolamento-multi-tenant-rls.md) | Isolamento multi-tenant com RLS e dois papéis | Aceite |
| [0006](0006-egress-em-duas-camadas.md) | Egress em duas camadas: bloqueio estático e allowlist por plano | Aceite (ponto 3 substituído pela 0009, ponto 2 pela 0021) |
| [0007](0007-autenticacao-delegada-oidc.md) | Autenticação delegada num IdP OIDC com MFA | Aceite |
| [0008](0008-cifra-de-envelope-por-tenant.md) | Cifra de envelope por tenant para as provas dos achados | Aceite |
| [0009](0009-zona-de-scan-implementada.md) | Zona de scan: broker com ACL, controlador de egress e resolver recursivo | Aceite |
| [0010](0010-ferramentas-dos-workers.md) | Ferramentas dos workers: proveniência fixada e naabu fora do MVP | Aceite |
| [0011](0011-zona-core-no-compose.md) | Zona core no Compose (API, orquestrador, processador, PostgreSQL) | Aceite |
| [0012](0012-exportacao-csv-e-pdf-sem-rede.md) | Exportação CSV e relatório PDF sem rede, com escritor de PDF próprio | Aceite (fontes alteradas pela 0022) |
| [0013](0013-bff-e-sessoes.md) | BFF do painel: login OIDC com PKCE e sessões cifradas no servidor | Aceite |
| [0014](0014-caddy-e-painel.md) | Caddy à frente do painel e do BFF (TLS, CSP, cadeia de IP) | Aceite |
| [0015](0015-diferencas-entre-scans.md) | Diferenças entre scans: novo, corrigido e reaberto, só com prova de cobertura | Aceite |
| [0016](0016-agendamento-de-scans.md) | Agendamento de scans com as mesmas regras de um pedido manual | Aceite |
| [0017](0017-tls-e-cabecalhos.md) | Verificações de TLS e cabeçalhos HTTP a partir do httpx | Aceite |
| [0018](0018-alertas.md) | Alertas por email e webhook, com controlo de SSRF e segredo selado | Aceite |
| [0019](0019-relatorio-executivo.md) | Relatório executivo em PDF: situação, 10 ações principais e evolução | Aceite |
| [0020](0020-retencao-rotacao-e-backups.md) | Retenção de 90 dias, rotação da KEK e backups cifrados para uma chave pública | Aceite |
| [0021](0021-egress-por-worker.md) | Egress por par (worker, alvo), anti-spoofing e zona de scan só IPv4 | Aceite |
| [0022](0022-identidade-visual-dos-relatorios.md) | Identidade visual dos relatórios: IBM Plex Sans e JetBrains Mono embutidas, sem HTML | Aceite, alterada pela 0032 |
| [0023](0023-sbom-e-imagens-assinadas.md) | SBOM CycloneDX e imagens assinadas com chave própria, sem registo público | Aceite |
| [0024](0024-fuzzing-da-api-e-autenticacao-primeiro.md) | Fuzzing da API com Schemathesis; 401 antes de qualquer validação do pedido | Aceite |
| [0025](0025-fuzzing-dos-parsers-e-mensagens-venenosas.md) | Fuzzing dos parsers com Hypothesis; mensagens aninhadas ou com tipos inesperados deixam de derrubar serviços | Aceite |
| [0026](0026-auditoria-de-configuracao-no-ci.md) | OSV-Scanner, testssl.sh, docker-bench-security e Scorecard no CI, com exceções justificadas | Aceite |
| [0027](0027-ataques-dirigidos-no-laboratorio.md) | Tokens forjados, troca de organização, sqlmap, ffuf e nuclei contra o laboratório em cada push | Aceite |
| [0028](0028-limite-de-pedidos-no-bff.md) | Limite de pedidos no BFF por IP, por sessão e no login, com 429 e Retry-After | Aceite |
| [0029](0029-gvisor-opcional-nos-workers.md) | gVisor (runsc) opcional para os workers, com o teste de worker comprometido no CI | Aceite |
| [0030](0030-revisao-com-tecnicas-de-bug-bounty.md) | Revisão com as técnicas do Claude-BugHunter; corrida no limite diário de scans corrigida | Aceite |
| [0031](0031-pentesters-autonomos-externos.md) | Shannon e ARTEX com modelo local, numa VM, com a rede fechada por nftables e ufw | Aceite |
| [0032](0032-identidade-visual-propria.md) | Identidade visual própria: família IBM Plex, paleta validada, marca e gráficos nos relatórios e no painel | Aceite |
| [0033](0033-kev-e-epss-em-producao.md) | KEV e EPSS em produção, equipamento de borda cruzado com o KEV e alertas sem scan | Aceite |
| [0034](0034-dns-email-e-takeover.md) | DNS, email (SPF, DMARC, DKIM, MTA-STS), DNSSEC, CAA e subdomain takeover como achados do domínio | Aceite |
| [0035](0035-segredos-no-codigo-publico.md) | jsscan: chaves de API e source maps no JavaScript do próprio site, sem nunca guardar nem testar o segredo | Aceite |
| [0036](0036-waf-cdn-e-origem-exposta.md) | WAF e CDN detetados pelo httpx e origem do site acessível sem eles | Aceite |
| [0037](0037-iso-27001-e-nis2.md) | Cada achado ligado aos controlos da ISO 27001:2022 e às medidas do NIS2 (DL 125/2025), no CSV e na API | Aceite |
| [0038](0038-reteste-de-um-achado.md) | Re-testar um achado só: um scan normal ao nome do achado, com o resultado ligado ao achado | Aceite |
| [0039](0039-prazos-e-resumo-mensal.md) | Prazos por prioridade visíveis em cada achado e resumo mensal pelos canais de alerta | Aceite |
| [0040](0040-dominios-parecidos-e-fugas.md) | Domínios parecidos registados (só DNS) e contas em fugas de dados pelo HIBP, sem guardar emails | Aceite |
| [0041](0041-kek-num-kms.md) | KEK no motor Transit do OpenBao ou do Vault, com passagem e rotação sem reescrever as provas | Aceite |
| [0042](0042-ipv6-na-zona-de-scan.md) | IPv6 na zona de scan: prefixo ULA fixo, pares de egress por família e as mesmas regras do IPv4 | Aceite |
| [0043](0043-assinatura-sem-chave.md) | Assinatura das imagens sem chave (Sigstore, Fulcio e Rekor) com identidade exata do workflow, além da chave do projeto | Aceite |
| [0044](0044-instalacao-rapida-e-idp-incluido.md) | Instalação rápida num comando, Keycloak incluído com OTP obrigatório e assistente do primeiro scan | Aceite |
| [0045](0045-criticidade-dono-e-decisoes-com-prazo.md) | Criticidade e dono por ativo ajustam a prioridade; risco aceite e falso positivo com justificação, aprovador e prazo | Aceite |
| [0046](0046-correcoes-prontas-e-resumo-semanal.md) | Correção pronta por achado (Caddy, nginx, Apache, DNS) validada com servidores reais; resumo semanal com três ações | Aceite |
| [0047](0047-expiracao-e-fim-de-vida.md) | Expiração do domínio por RDAP, aviso escalonado do certificado e software em fim de vida com catálogo fixo do endoflife.date | Aceite |
| [0048](0048-corpus-de-regressao-e-integridade.md) | Corpus de regressão das deteções, catálogo de RLS para tabelas futuras e templates nuclei verificados por SHA-256 | Aceite |
| [0049](0049-servicos-nao-http-expostos.md) | Serviços não-HTTP que não deviam estar abertos à Internet: catálogo de 19, portas acrescentadas ao nmap, correção e controlos | Aceite |
| [0050](0050-fila-duravel-e-break-glass.md) | Fila durável no broker (lista em curso por consumidor, retoma no arranque) e break-glass da KEK com partilha de Shamir | Aceite |
| [0051](0051-redesign-do-painel-e-dos-relatorios.md) | Painel como consola de trabalho (navegação lateral, visão geral), relatórios editoriais com capa e índice, novo relatório da superfície de ataque | Aceite |
| [0052](0052-painel-de-analise-e-enderecos.md) | Análise do achado ao lado da lista, evolução entre scans, mapa EPSS por CVSS, página de conformidade e endereços no painel | Aceite |
| [0053](0053-prova-tecnica-no-painel.md) | Prova técnica no painel, aberta a pedido: o processador decifra-a e sela-a para uma chave descartável, sem dar a KEK à API | Aceite |
