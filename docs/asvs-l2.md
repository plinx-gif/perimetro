# Matriz OWASP ASVS 5.0, nível 2

Critério de aceitação do Perímetro (especificação, "OWASP ASVS 5.0 nível 2"). Esta
matriz está organizada por capítulo e área de controlo, com a evidência (teste, ficheiro
ou ADR) que a comprova. Estado no fecho da fase 3 (15/12/2026).

Estados: Feito (implementado e testado), Parcial (parte implementada; falta o
indicado), Fase X (ainda não existe o componente), N/A (não aplicável).

| Capítulo | Área | Estado | Evidência | Falta |
| --- | --- | --- | --- | --- |
| V1 Codificação e sanitização | Saída de ferramentas tratada como não confiável (ANSI, controlo, bidi) | Feito | `core/sanitize.py`, `tests/test_parsers_and_sanitize.py` | Codificação no frontend (1d) |
| V1 | Injeção de fórmulas CSV | Feito | `sanitize.csv_safe`, `reports/csv_export.py`, `tests/test_reports.py` (todos os campos, variantes de largura total) | |
| V1 | Injeção em PDF e SSRF no gerador | Feito | ADR 0012 e 0022, `reports/pdf.py`, `reports/ttf.py`, gramática de operadores e ausência de rede em `tests/test_reports.py`, `tests/test_executive.py`, `tests/test_ttf.py` | |
| V1 | SSRF nos alertas (webhooks) | Feito | ADR 0018, `notifier/guard.py`, `tests/test_alert_guard.py`, ponta a ponta com recetor no laboratório | |
| V1 | Injeção de comandos nos scanners | Feito | argv em lista, sem shell, alvos validados, `tests/test_commands.py`, `tests/test_runner.py` | |
| V1 | XML seguro (XXE, billion laughs) | Feito | `defusedxml` com `forbid_dtd`, limite de 10 MB, `tests/test_parsers_and_sanitize.py` | |
| V2 Validação e lógica de negócio | Validação estrita de entradas (Pydantic `extra=forbid`) | Feito | `api/app.py`, `test_domain_validation_and_duplicates` (mass assignment) | |
| V2 | Domínios: IDNA, PSL, sufixos públicos | Feito | `core/domain.py`, `tests/test_domain.py` | |
| V2 | Limites anti-abuso (24 h por IP, pps, tetos de alvos e wildcard, 20 scans por dia por organização) | Feito | `egress/controller.py`, `orchestrator/planner.py`, `api/app.py`, `tests/test_scan_zone.py`, `tests/test_api.py`; limite de pedidos no BFF por IP, sessão e login (ADR 0028, `tests/test_ratelimit.py`, `tests/test_bff.py`, `bff_e2e.py`) | Proteção volumétrica (fora da aplicação) |
| V3 Frontend web | CSP estrita com Trusted Types, HSTS, COOP/CORP, sem scripts inline; React sem sinks de XSS (ESLint e teste) | Feito | ADR 0014, `deploy/caddy/Caddyfile`, `web/eslint.config.js`, `web/src/security.test.ts`, `deploy/tests/bff_e2e.py`, `deploy/tests/zap_baseline.sh` | Verificação de violações de CSP num browser real |
| V4 API e serviços web | Sem documentação pública da API, respostas sem detalhe interno | Feito | `openapi_url=None`, `test_openapi_docs_are_disabled` | |
| V4 | Contrato da API respeitado com qualquer entrada e qualquer papel; autenticação antes da validação | Feito | ADR 0024, `tests/test_api_fuzz.py` (Schemathesis), sqlmap e tokens forjados no laboratório (ADR 0027) | |
| V5 Ficheiros | Upload de ficheiros | N/A | Não há uploads | |
| V6 Autenticação | Delegada num IdP OIDC com MFA obrigatória | Feito | ADR 0007, `api/auth.py`, `test_rejects_without_mfa`, configuração de referência em `docs/idp.md`, `bff_e2e.py` (sem MFA não entra) | |
| V7 Sessões | Cookie `__Host-` HttpOnly, Secure, SameSite=Strict; 30 min inativa, 8 h no máximo; novo identificador em cada login; sessão guardada como hash e payload cifrado | Feito | ADR 0013, `bff/sessions.py`, `tests/test_bff.py` | |
| V3/V4 | CSRF: SameSite=Strict, `Sec-Fetch-Site`, `Origin` e cabeçalho próprio em métodos que alteram estado | Feito | `bff/app.py`, `test_unsafe_methods_require_csrf_defences` | |
| V8 Autorização | Autorização por objeto, RBAC, 404 para não membros | Feito | `api/app.py::org_transaction`, `test_rbac`, `test_idor_other_org_is_404` | |
| V8 | Isolamento entre tenants no motor (FORCE RLS, WITH CHECK, FK compostas) | Feito | ADR 0005, `tests/test_db_rls.py` (incluindo pool concorrente) | |
| V9 Tokens autocontidos | JWT: algoritmos assimétricos fixos, alg ligado à chave, claims obrigatórias | Feito | `api/auth.py`, testes de `alg none`, confusão HMAC e kid desconhecido | |
| V9 | Planos de execução assinados (Ed25519, key_id, validade, nonce) | Feito | ADR 0002, `tests/test_manifest.py` | |
| V10 OAuth e OIDC | Code + PKCE S256, state, nonce, cliente confidencial, ID token validado (iss, aud, azp, nonce, MFA), mix-up (issuer da descoberta), sem redirecionamentos | Feito | ADR 0013, `bff/oidc.py`, `tests/test_bff.py` | |
| V11 Criptografia | AES-256-GCM por tenant, AAD ligado à linha, KEK fora da BD, rotação da KEK | Feito | ADR 0008, ADR 0020, `tests/test_crypto.py`, `tests/test_retention.py` | |
| V11 | Comparações em tempo constante | Feito | `verification.check_challenge` (`hmac.compare_digest`) | |
| V12 Comunicações | TLS na fronteira com certificado ACME e HSTS de 2 anos (Caddy: TLS 1.2 e 1.3, só cifras AEAD) | Feito | ADR 0014, `deploy/caddy/Caddyfile`, `deploy/tests/bff_e2e.py` | O tráfego interno (BD, broker) não usa TLS: fica em redes Docker internas, sem saída |
| V13 Configuração | Segredos fora do código, ficheiros 0600/0640, Docker secrets | Feito | `deploy/scripts/init_secrets.py`, gitleaks no CI | Gestor de segredos externo (depois do MVP) |
| V13 | Contentores endurecidos (read-only, sem capabilities, sem root, sem socket Docker, limites de CPU e memória) | Feito | `tests/test_compose_policy.py`, `deploy/tests/compromised_worker.sh` (runc e gVisor), CIS Docker Benchmark (ADR 0026) | |
| V12 Comunicações seguras | TLS 1.2+ com cifras fortes, HSTS e cadeia válida | Feito | ADR 0026, testssl.sh com nota A+ no CI (`deploy/tests/tls_audit.sh`) | |
| V13 | Dependências fixadas por hash e imagens por digest | Feito | `requirements/*.lock`, Dockerfiles, Dependabot com cooldown | Proveniência SLSA (depois do MVP) |
| V13 | SBOM CycloneDX das imagens e do painel; imagens assinadas pelo digest com SBOM atestado | Feito | ADR 0023, `deploy/release/`, `tests/test_check_sbom.py`, `deploy/tests/signing.sh` (CI) | Registo de transparência público quando o repositório for público |
| V14 Proteção de dados | Cifra das provas em repouso; retenção de 90 dias; backups cifrados para chave pública; rotação da KEK | Feito | ADR 0008, ADR 0020, `tests/test_retention.py`, `deploy/tests/backup_restore.sh` | Prazo do registo de auditoria fica a cargo de cada instalação |
| V14 | Acesso às provas só a pedido, para analistas e administradores, com auditoria e limite por hora; a API não tem a KEK | Feito | ADR 0053, `tests/test_evidence.py`, `deploy/tests/api_e2e.py` | |
| V15 Código e arquitetura seguros | Modelo de ameaças, ADR, SAST, SCA, contentores | Feito | `docs/threat-model.md`, `docs/adr/`, CI (Semgrep, CodeQL, bandit, pip-audit, Trivy, Hadolint) | |
| V16 Registos e erros | Registos JSON sem injeção e sem segredos | Feito | `core/logs.py`, `tests/test_logs.py` | Envio para fora do anfitrião (depois do MVP) |
| V16 | Eventos de segurança (autenticação e autorização falhadas) | Feito | `test_auth_failures_are_logged_without_token` | |
| V16 | Auditoria só de acréscimo com IP de origem | Feito | `audit_log` sem UPDATE/DELETE, `test_audit_log_is_append_only`, `test_audit_records_source_ip` | |
| V17 WebRTC | | N/A | | |
