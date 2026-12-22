# Laboratório

Scan real, ponta a ponta, com a mesma zona de scan de produção e um alvo próprio.
Corre no CI em cada push (`deploy/tests/lab_scan.sh`, job "zona de scan").

## Como funciona
1. O resolver da zona de scan carrega `deploy/lab/unbound-lab.conf`: a configuração de
   produção mais a zona local `example.com` (reservada pela IANA, RFC 2606; nunca é um
   cliente real). A zona tem o A/PTR do alvo e o TXT de verificação.
2. O planeador corre sem atalhos: verifica o TXT, resolve o nome, confirma o PTR e só
   dá estado ACTIVE porque a política tem `lab_mode` e a rede do lab explícita.
3. Workers e egress só aceitam o plano porque têm `PERIMETRO_ALLOW_LAB=1` na
   configuração local (`deploy/lab/compose.lab.yaml`). Um plano assinado em modo lab é
   recusado em produção.
4. A tabela nftables de produção bloqueia 172.16.0.0/12. `deploy/lab/lab-nft.sh`
   acrescenta uma regra antes desse bloqueio que só aceita o alvo do lab se o IP também
   estiver em `@allowed_v4`, isto é, se houver um plano aceite pelo egress.
5. nmap, httpx e nuclei reais correm nos três workers; o teste exige a porta 443 aberta,
   HTTP 200 e o achado `git-config`, e prova que o alvo está inacessível ao worker antes
   do plano e depois da revogação.

## Ponta a ponta pela API
`deploy/tests/lab_api_e2e.sh` arranca a stack completa (core + zona de scan + lab) e
`deploy/tests/api_e2e.py` faz o percurso de um cliente: organização criada pelo
operador, domínio registado, TXT publicado (o resolver do lab é reiniciado), domínio
verificado, scan pedido pela API, scan real, achado `git-config` em P1 na API. Verifica
também 401 sem MFA, 404 entre organizações, scan recusado antes da verificação e que um
worker não chega à BD, à API nem ao resolver core. O IdP é simulado com um JWKS local
(`deploy/tests/lab_support.py`), só montado pela sobreposição do laboratório.

## Painel, login e ZAP
O mesmo script testa o percurso de um browser, a partir de um contentor na rede `edge`
(`deploy/tests/bff_e2e.py`):

- o Caddy serve o painel com a CSP, o HSTS e os restantes cabeçalhos, também nos 404;
- a API não é acessível diretamente pelo Caddy, só pelo BFF;
- o login passa pelo IdP do laboratório (`deploy/lab/idp.py`) com PKCE e termina num
  cookie `__Host-` com `SameSite=Strict`;
- pedidos de outra origem, sem `Origin` ou sem o cabeçalho anti-CSRF são recusados;
- um utilizador sem MFA não entra e um administrador de outra organização recebe 404;
- a auditoria guarda o IP real do cliente, mesmo com um `X-Forwarded-For` forjado.

No fim corre o ZAP. O `zap_baseline.sh` faz uma análise passiva ao painel e às rotas do
BFF. O `zap_api.py` gera a OpenAPI a partir do código, com os ids reais criados pelo
teste, e faz uma análise ativa e autenticada à API. Qualquer aviso falha o CI, a não ser
que esteja revisto e justificado em `deploy/lab/zap/`.

## Bateria de ataques com ferramentas livres
`deploy/tests/lab_ataques.sh` (trabalho `attacks` do CI) corre contra a stack completa,
com `deploy/tests/seed_lab.py` a criar duas organizações, um domínio verificado e um
scan real. Tudo com software livre e sem serviços pagos:

1. ZAP com sessão real do painel (`zap_painel.py`): análise ativa a todas as rotas da
   API através do BFF, com o cookie `__Host-` e os cabeçalhos anti-CSRF. Exige pelo
   menos 500 pedidos autenticados contados nos logs do BFF, nenhum 500 e a sessão
   ainda válida no fim.
2. Schemathesis contra a API viva (`schemathesis_live.py`): o dono nunca recebe 5xx e
   as respostas cumprem o esquema; a outra organização nunca recebe 2xx, nos dois
   sentidos; sem credenciais ou sem MFA dá 401.
3. Browser real (`browser_e2e.py`, Playwright/Chromium em `lab-browser`): XSS
   armazenado em nomes de organizações, no email vindo do IdP e nos formulários; nada
   executa, Trusted Types recusa `innerHTML` e a CSP bloqueia a exfiltração. Sessão:
   fixação, atributos do cookie, CSRF por formulário, iframe, logout e cookie antigo.
4. Keycloak real (`compose.keycloak.yaml`, `keycloak_e2e.py`): login com password e
   TOTP; conta sem MFA recusada; 7 `redirect_uri` maliciosos, `state` adulterado,
   login CSRF, callback repetido, sem PKCE, PKCE `plain`, fluxo implícito, código
   intercetado com o segredo do cliente e verificador errado, password grant e força
   bruta.
5. OpenBao real (`compose.openbao.yaml`, `kms_e2e.sh`): migração das DEK para o KMS,
   scan completo, 9 operações proibidas ao token da aplicação, só o processador chega
   ao KMS, KMS selado e token revogado sem perda de dados, rotação e `rewrap-kms`.
6. DNS rebinding (`rebind_dns.py`, `rebinding_e2e.py`): um servidor DNS atacante com
   TTL 0. Nome para 169.254.169.254 e para o IP da BD recusado no planeamento; nome
   trocado entre o planeamento e o worker recusado pelo worker, com o motivo visível
   no passo.
7. HIBP (`hibp_mock.py`, `hibp_e2e.sh`): simulador HTTPS da API v3. Só domínios
   verificados são consultados, a chave vai só na pesquisa por domínio e não aparece
   nos logs, os nomes das contas não ficam na BD, e 401, 429, respostas enormes e lixo
   não estragam os achados.

Com `KEEP_STACK=1` a stack fica de pé no fim, para investigar.

## O alvo
`deploy/lab/target.py`: HTTPS na 443 com certificado gerado no arranque, cabeçalho
`Server: nginx/1.18.0` e `/.git/config` exposto de propósito. Sem segredos: tudo o que
serve está neste repositório. O handshake TLS é feito por thread para que o `nmap -sV`
e as ~1500 templates do nuclei não o deixem sem resposta.

## O que o laboratório já apanhou
- `-ept` e flags reais validados contra as versões fixadas das ferramentas.
- O nuclei a fazer DNS por conta própria: passou a ligar ao IP revalidado pelo worker
  com Host e SNI do nome (sem janela de rebinding).
- 512 MB não chegam ao nuclei (OOM, rc 137): `worker-vuln` tem 2 GB.
- `-omit-raw`: o resultado deixa de trazer pedido/resposta em bruto (minimização).
- Um passo de scan sem alvo analisado (por exemplo, recusado por rebinding) aparecia
  como `ok` sem motivo. Agora mostra "nenhum alvo analisado" e a razão.
- O comando `migrate-kms` documentado falhava sem a password do dono da BD.

- O nuclei saltava o alvo em silêncio depois de vários timeouts (limite de erros por
  host) e devolvia 0 resultados. Agora corre com `-no-mhe -retries 2`.
- Os 404 gerados pelo Caddy saíam sem HSTS nem X-Frame-Options e com `Server: Caddy`
  (encontrado pelo ZAP).

## Pendentes conhecidos
- O nuclei avisa ~262 templates com erro de execução nesta combinação de versões; não
  afeta as tags usadas no teste, mas tem de ser revisto antes de promover templates.
