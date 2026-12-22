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
    G[Exportação CSV e PDF, sem rede, ADR 0012 e 0022]
    N[Notificador de alertas, rede própria]
    N --> DB
    I[Serviço intel, papel e rede próprios] --> DB
  end
  subgraph SZ[Zona de scan: semi-confiável, presumida comprometível]
    B[Broker de scan] --> W[Workers de portas, web e vulnerabilidades]
  end
  E[Controlador de egress no anfitrião]
  U -- TB1 HTTPS + OIDC --> C
  O -- TB2 plano assinado Ed25519 --> B
  W -- TB3 resultados não confiáveis --> P
  W -- TB4 só pares worker/alvo do plano --> E --> T
  F -- TB5 HTTPS preso a IP público, validação de esquema e anomalias --> I
  N -- TB6 webhooks e SMTP para destinos do cliente --> X[Recetores externos]
```

| Fronteira | O que a atravessa | Controlo principal | Teste |
| --- | --- | --- | --- |
| TB1 Utilizador para API | Pedidos HTTP | Caddy (TLS, cabeçalhos, limites de corpo e tempo), BFF (sessão `__Host-`, CSRF), OIDC com MFA, RBAC por organização, RLS forçada, CSP. Limite de pedidos por IP, por sessão e no login (ADR 0028; por processo, sem proteção volumétrica) | `tests/test_api.py`, `tests/test_db_rls.py`, `tests/test_bff.py`, `deploy/tests/bff_e2e.py`, ZAP |
| TB2 Orquestrador para zona de scan | Planos de execução | Ed25519 com `key_id`, validade de 2 h, `nonce`, tetos nos parâmetros | `tests/test_manifest.py` |
| TB3 Zona de scan para Processador | Resultados | Esquema, tamanho, alvos só do plano, sanitização | `tests/test_parsers_and_sanitize.py` |
| TB4 Zona de scan para Internet | Tráfego de scan | nftables estático (forward e input), allowlist de pares (worker, alvo) por plano com expiração, anti-spoofing por IP fixo de worker, IPv4 e IPv6 com as mesmas regras e pares por família, resolver endurecido, revalidação no worker (ADR 0021, ADR 0042) | `tests/test_scan_zone.py`, `deploy/tests/compromised_worker.sh` (CI, com runc e runsc) |
| TB5 Feeds para o serviço intel | KEV da CISA e EPSS | Descarga com as regras dos webhooks (só HTTPS na 443, IP público preso, sem redirecionamentos, teto de 64 MB, gzip com teto); esquema estrito, recusa de quedas anómalas e de versões mais antigas; só o papel `perimetro_intel` escreve os feeds, num esquema fora dos tenants; reavaliação sob RLS, sem permissão para mudar o estado de um achado (ADR 0033) | `tests/test_intel.py`, `tests/test_edge.py`, `tests/test_intel_db.py`, `deploy/tests/intel_e2e.sh` |
| TB6 Notificador para Internet | Alertas (webhook assinado com HMAC, email por STARTTLS) | Só HTTPS na 443 e nomes DNS; todos os IP resolvidos têm de ser públicos e a ligação fica presa ao IP validado; sem redirecionamentos nem proxy do ambiente; resposta limitada a 4 KB; segredo do webhook selado para a chave pública (a API não o consegue ler); rede Docker própria (ADR 0018) | `tests/test_alert_guard.py`, `tests/test_alert_service.py`, ponta a ponta com recetor no laboratório |
| TB7 CI para quem instala | Imagens e SBOM da versão | Imagens assinadas pelo digest com a chave do projeto; SBOM CycloneDX validado e anexado como atestado assinado; verificação com a chave pública do repositório (ADR 0023) | `deploy/tests/signing.sh` (CI), `tests/test_check_sbom.py` |

## O que cada tecnologia garante e o que não garante

| Tecnologia | Garante | Não garante | Complemento obrigatório |
| --- | --- | --- | --- |
| FastAPI + Pydantic | Validação estrutural e de tipos das entradas, OpenAPI | Que a operação seja autorizada ou faça sentido no negócio | Autorização por objeto e validação de negócio em cada endpoint |
| PostgreSQL + RLS | Filtro por tenant no motor, mesmo com erro na aplicação | Proteção contra superutilizador, `BYPASSRLS` ou políticas erradas | Dois papéis, `FORCE RLS`, `WITH CHECK`, testes com dois tenants (ADR 0005) |
| React + TypeScript | Escape de texto em JSX; erros de tipo em desenvolvimento | Segurança em runtime (os tipos desaparecem), XSS por `dangerouslySetInnerHTML`, `href` com `javascript:` ou manipulação direta do DOM | CSP estrita, lint `react/no-danger`, URLs validados com `safe_url` no backend e regra equivalente no frontend |
| Docker | Separação de processos, sistema de ficheiros e rede | Isolamento de kernel: os contentores partilham o kernel do anfitrião | Endurecimento da ADR 0004, nada de socket Docker, gVisor opcional nos workers (ADR 0029) |
| gVisor (runsc), opcional | Kernel em espaço de utilizador entre as ferramentas de scan e o kernel do anfitrião | Ausência de falhas no próprio gVisor; nada muda no tráfego permitido | Egress por nftables continua obrigatório; worker comprometido testado com runsc no CI (ADR 0029) |
| nftables | Bloqueio no kernel no momento da ligação | Controlo do conteúdo do tráfego permitido | Allowlist por plano e por worker, resolver fixado (ADR 0006, ADR 0021) |
| Ed25519 | Origem e integridade do plano | Autorização efetiva, frescura ou unicidade por si só | Revalidação no worker, validade curta, `nonce` (ADR 0002) |
| OIDC + MFA | Autenticação forte delegada a um IdP testado | Autorização dentro da aplicação; MFA real quando o IdP declara `amr` sem a aplicar | RBAC na API e configuração do IdP auditada (ADR 0007) |
| cosign (chave própria) | Que a imagem com aquele digest foi assinada por quem tem a chave do projeto, e que o SBOM atestado é o publicado | Que o código não tem vulnerabilidades; registo público de assinaturas (não há Rekor, por decisão) | Chave só nos segredos do GitHub, rotação documentada, keyless quando o repositório for público (ADR 0023) |
| Fontes TrueType embutidas | Aspeto consistente do PDF em qualquer leitor | Que o leitor de PDF do cliente não tenha falhas no tratamento de fontes | Ficheiros oficiais com SHA-256 fixado, nunca fontes vindas de dados (ADR 0022) |
| AES-256-GCM por tenant | Provas ilegíveis num dump ou backup sem a KEK; ciphertext preso à linha e ao tenant | Confidencialidade com a KEK e a BD comprometidas em conjunto; metadados em claro | KEK fora da BD, anfitrião endurecido (ADR 0008) |
| Provas seladas por pedido | Que a API mostra uma prova sem ter a KEK, e que um dump da BD não abre o que foi pedido | Uma API comprometida: pode pedir provas em nome de um analista, uma a uma | 60 aberturas por hora e por organização, contadas na BD, papel confirmado no processador e auditoria escrita por ele (ADR 0053) |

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
| 2 | SSRF nos alertas (IP privados, rebinding, redirecionamentos, IPv6 com IPv4 embutido), reposição real de backups cifrados com backup adulterado recusado, rotação da KEK, egress por par (worker, alvo) com anti-spoofing e contentor intruso, gramática de operadores no PDF com fontes embutidas, SBOM verificado contra os lockfiles, assinatura com outra chave, imagem não assinada e SBOM alterado recusados |
| 3 | Fuzzing da API pelo OpenAPI e dos parsers (Schemathesis, Hypothesis), testssl.sh, CIS Docker Benchmark, OpenSSF Scorecard, OSV-Scanner, tokens forjados, troca de organização, sqlmap, ffuf e nuclei contra o laboratório, limite de pedidos (429), worker comprometido também no gVisor |
| 4 | Feeds envenenados ou mais antigos, bomba gzip, papel do intel sem acesso ao broker e à zona de scan, decisões humanas respeitadas na reavaliação; respostas DNS adversas (timeouts não fecham achados, respostas e cadeias CNAME com tetos); jsscan com HTML e scripts hostis (redirecionamentos para fora, scripts de terceiros, respostas enormes, JSON inválido), saída do worker com segredos ou campos forjados recusada no processador |
| Seguintes | Pentest por terceiros com o pacote de `docs/pentest.md`, exercícios de compromisso de contas |
