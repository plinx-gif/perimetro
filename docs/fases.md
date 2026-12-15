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
| 2 | Diferenças entre scans, agendamento, alertas, TLS e cabeçalhos, relatórios executivos | v1.0 com SBOM e imagens assinadas | Por fazer |

## Rastreabilidade das 8 lacunas da revisão red team

| Lacuna | Controlo | Teste de regressão |
| --- | --- | --- |
| TXT a autorizar scans ao IP de uma vítima | `netpolicy.decide`: IP só ACTIVE com bloco declarado ou PTR confirmado | `test_netpolicy.py::test_txt_does_not_authorize_victim_ip` |
| Infraestrutura partilhada analisada | Sufixos CNAME e redes partilhadas dão PASSIVE | `test_shared_cname_never_active`, `test_shared_network_never_active` |
| Verificação de sufixos públicos | PSL com `accept_unknown=False` | `test_domain.py::test_scope_rejects_public_suffix_and_unknown_tld` |
| SSRF por redirect para rede interna | nftables com bloqueio estático e allowlist por plano; httpx sem redirects | `deploy/tests/compromised_worker.sh` (CI, contentores reais) |
| interactsh público | `-no-interactsh` fixo no comando | `test_commands.py::test_nuclei_hardened_flags` |
| Redis partilhado com a zona de scan | Plano Ed25519 só com chave pública nos workers; broker de scan separado com ACL por papel (ADR 0009) | `test_manifest.py`, `test_broker_acl.py`, sonda no CI |
| SSRF no gerador de PDF | Escritor de PDF próprio, só texto, sem HTML nem URLs (ADR 0012) | `tests/test_reports.py` (sem rede, só imports permitidos) |
| Base de dados como lista de alvos | Cifra de envelope por tenant das provas (ADR 0008); metadados em claro documentados como risco residual | `tests/test_crypto.py::test_evidence_is_not_stored_in_clear` |
