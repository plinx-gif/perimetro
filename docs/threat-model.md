# Modelo de ameaças e fronteiras de confiança

Metodologia: STRIDE por componente, revisto em cada fase. O detalhe de cada vetor e
controlo está na especificação; aqui ficam as fronteiras, os fluxos e o que cada
tecnologia garante e não garante.

## Fronteiras de confiança

```mermaid
flowchart LR
  subgraph EXT[Exterior: não confiável]
    U[Utilizador]
    T[Alvos analisados]
    F[Feeds KEV, EPSS, NVD]
  end
  subgraph CP[Plano de controlo: confiável]
    C[Caddy] --> A[API]
    A --> O[Orquestrador]
    A --> DB[(PostgreSQL RLS)]
    O --> DB
    P[Processador] --> DB
    G[Exportação CSV e PDF, sem rede, ADR 0012]
  end
  subgraph SZ[Zona de scan: semi-confiável, presumida comprometível]
    B[Broker de scan] --> W[Workers recon, web, rede]
  end
  E[Controlador de egress no anfitrião]
  U -- TB1 HTTPS + OIDC --> C
  O -- TB2 plano assinado Ed25519 --> B
  W -- TB3 resultados não confiáveis --> P
  W -- TB4 só pares worker/alvo do plano --> E --> T
  F -- TB5 validação de esquema e anomalias --> P
```

| Fronteira | O que a atravessa | Controlo principal | Teste |
| --- | --- | --- | --- |
| TB1 Utilizador para API | Pedidos HTTP | Caddy (TLS, cabeçalhos, limites de corpo e tempo), BFF (sessão `__Host-`, CSRF), OIDC com MFA, RBAC por organização, RLS forçada, CSP. Sem limite de pedidos por IP (risco residual, ADR 0014) | `tests/test_api.py`, `tests/test_db_rls.py`, `tests/test_bff.py`, `deploy/tests/bff_e2e.py`, ZAP |
| TB2 Orquestrador para zona de scan | Planos de execução | Ed25519 com `key_id`, validade de 2 h, `nonce`, tetos nos parâmetros | `tests/test_manifest.py` |
| TB3 Zona de scan para Processador | Resultados | Esquema, tamanho, alvos só do plano, sanitização | `tests/test_parsers_and_sanitize.py` |
| TB4 Zona de scan para Internet | Tráfego de scan | nftables estático (forward e input), allowlist de pares (worker, alvo) por plano com expiração, anti-spoofing por IP fixo de worker, sem IPv6, resolver endurecido, revalidação no worker (ADR 0021) | `tests/test_scan_zone.py`, `deploy/tests/compromised_worker.sh` (CI) |
| TB5 Feeds para Processador | Dados de threat intelligence | Esquema estrito, recusa de quedas anómalas | `tests/test_intel.py` |

## O que cada tecnologia garante e o que não garante

| Tecnologia | Garante | Não garante | Complemento obrigatório |
| --- | --- | --- | --- |
| FastAPI + Pydantic | Validação estrutural e de tipos das entradas, OpenAPI | Que a operação seja autorizada ou faça sentido no negócio | Autorização por objeto e validação de negócio em cada endpoint |
| PostgreSQL + RLS | Filtro por tenant no motor, mesmo com erro na aplicação | Proteção contra superutilizador, `BYPASSRLS` ou políticas erradas | Dois papéis, `FORCE RLS`, `WITH CHECK`, testes com dois tenants (ADR 0005) |
| React + TypeScript | Escape de texto em JSX; erros de tipo em desenvolvimento | Segurança em runtime (os tipos desaparecem), XSS por `dangerouslySetInnerHTML`, `href` com `javascript:` ou manipulação direta do DOM | CSP estrita, lint `react/no-danger`, URLs validados com `safe_url` no backend e regra equivalente no frontend |
| Docker | Separação de processos, sistema de ficheiros e rede | Isolamento de kernel: os contentores partilham o kernel do anfitrião | Endurecimento da ADR 0004, nada de socket Docker, microVMs na Fase 3 |
| nftables | Bloqueio no kernel no momento da ligação | Controlo do conteúdo do tráfego permitido | Allowlist por plano e por worker, resolver fixado (ADR 0006, ADR 0021) |
| Ed25519 | Origem e integridade do plano | Autorização efetiva, frescura ou unicidade por si só | Revalidação no worker, validade curta, `nonce` (ADR 0002) |
| OIDC + MFA | Autenticação forte delegada a um IdP testado | Autorização dentro da aplicação; MFA real quando o IdP declara `amr` sem a aplicar | RBAC na API e configuração do IdP auditada (ADR 0007) |
| AES-256-GCM por tenant | Provas ilegíveis num dump ou backup sem a KEK; ciphertext preso à linha e ao tenant | Confidencialidade com a KEK e a BD comprometidas em conjunto; metadados em claro | KEK fora da BD, anfitrião endurecido (ADR 0008) |

## Testes de segurança por fase

Os testes de segurança começam na fase 0 e acompanham todas as fases; a fase final é a
validação adversarial integrada, não o início dos testes.

| Fase | Testes de segurança |
| --- | --- |
| 0 | SAST (Semgrep, CodeQL, bandit), SCA (pip-audit), segredos (gitleaks), Trojan Source |
| 1a | Vetores da revisão red team: IP de vítima, sufixos públicos, infraestrutura partilhada, replay, adulteração e rotação de chaves, XXE, injeção CSV, tarpits |
| 1b | IDOR, RBAC, isolamento entre tenants com pool concorrente |
| 1c | Worker comprometido (tentar chegar à API, BD, Redis, metadados e IP fora do plano), caos DNS com TTL de 1 s, limite de 24 h por IP e revogação em nftables real, Hadolint e Trivy às imagens |
| 1d | ZAP passivo ao painel e ativo e autenticado à API, login com PKCE, CSRF, IDOR e sessões ponta a ponta, injeção em PDF e CSV |
| 2 e seguintes | Testes de intrusão completos, recuperação de backups, exercícios de compromisso de contas |
