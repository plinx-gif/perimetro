# ADR 0027: Ataques dirigidos no laboratório

- Estado: Aceite (15/12/2026).

## Contexto
O fuzzing (ADR 0024 e 0025) e a auditoria de configuração (ADR 0026) não fazem o que
um atacante faria primeiro contra uma instalação: forjar tokens, trocar de
organização, procurar injeções SQL, enumerar rotas e ficheiros esquecidos e correr um
scanner de vulnerabilidades web. O passo 3.4 junta estes ataques ao teste ponta a
ponta do laboratório, contra os contentores reais.

## Decisão
`deploy/tests/attack_lab.sh`, chamado pelo `lab_api_e2e.sh` e obrigatório no CI:

1. Tokens forjados contra a API em execução: outra chave com o mesmo `kid`, `alg:
   none`, HS256 com o JWKS como segredo (confusão de algoritmo), emissor e audiência
   errados, expirado, sem MFA e `kid` desconhecido. Todos têm de dar 401.
2. O administrador da organização B chama as 18 rotas da organização A com os
   identificadores reais: só 404 ou 422, nunca 2xx nem 403 (que revelaria que existe).
3. sqlmap 1.10.12 (nível 3, risco 2, técnicas booleana, erro, UNION e tempo) a cada
   parâmetro de caminho, query e corpo JSON, autenticado. Exige prova de que testou
   ("not injectable") e nenhuma injeção.
4. ffuf 2.3.0 com a lista `common.txt` do SecLists (commit e SHA-256 fixos): nada na
   raiz além do painel; em `/auth` só as quatro rotas do BFF; em `/api/v1` a mesma
   resposta 401 para qualquer caminho, sem permitir enumerar rotas sem sessão.
5. nuclei (o binário e os templates do worker) ao painel, a partir da rede edge: falha
   com qualquer achado low ou acima.

Resultado da primeira corrida: nenhuma falha de segurança. Dois ajustes ao Caddy:

- caminhos com segmentos ocultos (`/.git/config`, `/.env`) davam 200 com o index.html
  do SPA. Não havia fuga (os ficheiros não existem), mas um 200 gera falsos positivos
  em scanners e auditorias. Passam a 404, exceto `/.well-known/`;
- `X-Permitted-Cross-Domain-Policies: none` (o nuclei assinalou a falta, como info).

## Consequências
- O teste ponta a ponta demora mais cerca de 6 minutos.
- Os ataques correm com as ferramentas e listas públicas mais comuns. Um atacante com
  tempo e conhecimento do código faz mais do que isto; por isso o passo 3.6 prepara um
  pentest externo.
