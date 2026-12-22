# ADR 0052: Análise do achado ao lado da lista, evolução, conformidade e endereços

- Estado: Aceite (22/12/2026). Completa a ADR 0051.

## Contexto
O redesign da ADR 0051 deu ao painel uma identidade, mas as páginas ainda partilhavam o
mesmo esqueleto (cabeçalho, bloco, tabela) e quatro coisas pedidas ficavam por responder:
porque é que um achado tem aquela prioridade, como tem evoluído a exposição, que CVE têm
maior probabilidade de exploração e que controlos da ISO 27001 e do NIS2 estão em causa.
As regras sem CVE apareciam pelo identificador interno (`dns-dmarc-em-falta`), que quem
decide não reconhece. E não havia forma de enviar a um colega o endereço de um achado.

## Decisão
1. Um achado abre num painel de análise ao lado da lista, sem se perder o sítio. Mostra os
   três critérios do motor pela ordem em que decidem (KEV, EPSS a partir de 10 %, CVSS a
   partir de 7,0) e qual decidiu, os prazos, a decisão em vigor, a correção e, nas CVE, a
   ligação ao NVD e ao CVE.org. Re-testar, decidir e revogar passam da linha para o painel.
   Abaixo de 1180 px o painel ocupa o lugar da lista até ser fechado.
2. A explicação é só apresentação: os limites repetem os de `intel/scoring.py` e o painel
   nunca calcula uma prioridade. Se o motor mudar, `FindingPanel.tsx` tem de o acompanhar.
3. As regras têm nome legível e uma frase sobre o risco (`web/src/regras.ts`). Uma regra
   nova sem entrada continua a aparecer pelo identificador.
4. A visão geral ganha a evolução (novos e reabertos contra corrigidos, nos dez scans
   concluídos mais recentes, sem re-testes) e o mapa de EPSS por CVSS com os limites do
   motor desenhados. A evolução usa `GET /scans/{id}/changes`, um pedido por scan. A API não
   dá a data dos scans, por isso o eixo é a ordem, e o gráfico di-lo.
5. A página Conformidade mostra `GET /compliance` (ADR 0037): Anexo A por tema e as dez
   medidas do artigo 21.º, n.º 2, do NIS2. As três que uma análise externa não observa
   aparecem como tal. A página repete que a ausência de achados não prova conformidade.
6. Cada página, pesquisa e achado tem endereço no fragmento do URL (`#/achados/<id>`). O
   fragmento não chega ao servidor, só escolhe o que se mostra, e só aceita um UUID.
   A autorização continua toda na API.
7. Nada muda na API, na base de dados nem nas regras. Nenhuma dependência nova.

## Consequências
- A visão geral e os Scans fazem até dez pedidos a mais ao abrir. Cabe no limite por
  sessão da ADR 0028.
- A lista de achados usa container queries, que existem em todos os browsers suportados
  desde 2023.
- As provas ficaram fora do painel nesta decisão. A ADR 0053 mostra-as, a pedido.
