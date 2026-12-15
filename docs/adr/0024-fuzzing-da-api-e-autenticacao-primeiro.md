# ADR 0024: Fuzzing da API e autenticação antes da validação

- Estado: Aceite (15/12/2026).

## Contexto
Os testes da API eram escritos à mão: cobrem os casos que nos lembramos de testar. O
passo 3.1 juntou o Schemathesis, que gera pedidos a partir do OpenAPI da própria
aplicação (corpos e parâmetros válidos e inválidos, métodos não declarados, bytes
ilegíveis) e verifica as respostas contra o contrato.

Logo na primeira corrida encontrou dois problemas:

1. Um pedido sem sessão, com corpo inválido, recebia 422 com o detalhe da validação
   (campo, tipo esperado, valor recebido) em vez de 401. O FastAPI valida o corpo antes
   de resolver as dependências, e a autenticação é uma dependência. Um anónimo podia
   assim mapear o esquema de entrada de todas as rotas sem credenciais. Gravidade baixa
   (não expõe dados de tenants), mas viola a regra de que nada é processado sem sessão.
2. O OpenAPI não descrevia as respostas reais: os erros 401/403/404/409/429/503 não
   estavam declarados, os 422 das regras da aplicação (texto) não cabiam no esquema
   do FastAPI (lista) e as exportações apareciam como JSON em vez de CSV e PDF.

## Decisão
1. Os erros de validação (422) e de corpo ilegível (400) em rotas `/v1/` só são
   devolvidos a quem tem um token válido. Sem ele, a resposta é 401, igual à de
   qualquer outro pedido sem sessão. A verificação do token aqui não toca na base de
   dados.
2. O OpenAPI declara todas as respostas de erro e os tipos reais das exportações. Os
   erros das rotas CSV/PDF ficam documentados como JSON.
3. `tests/test_api_fuzz.py` corre cada operação em quatro papéis: administrador da
   organização (nenhum 5xx, resposta conforme o esquema, cabeçalhos de segurança),
   viewer (nenhuma alteração), sem sessão (sempre 401) e membro de outra organização
   (nunca 2xx; só 404, 400 ou 422). Métodos não declarados têm de dar 405.
4. No pytest normal correm 30 exemplos por operação e papel; o CI tem um passo extra
   com 150.

## Consequências
- O contrato da API passa a ser verificado em cada commit, e o ZAP ativo usa o mesmo
  documento mais completo.
- O fuzzing é tão bom quanto o esquema: valores dentro do esquema que acionem lógica
  rara podem escapar. Não substitui os ataques dirigidos do passo 3.4 nem um pentest.
