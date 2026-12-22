# ADR 0051: Redesign do painel e dos relatórios

- Estado: Aceite (22/12/2026). Substitui a parte do painel e a composição dos PDF da
  ADR 0032. Mantêm-se a marca, a paleta das prioridades, as fontes fixadas por SHA-256 e a
  gramática de operadores do escritor de PDF.

## Contexto
O painel tinha nascido por passos: separadores no topo, um cartão por assunto e a mesma
composição em todas as páginas. Quem entrava via uma lista, não a resposta a "qual é a
minha exposição e o que corrijo primeiro?". Os PDF eram corretos mas liam-se como uma
exportação: sem capa, sem índice, e o técnico não dizia como corrigir. Não havia documento
com o inventário do que está visível na Internet.

## Decisão
1. O painel é uma consola de trabalho. Coluna de navegação escura, agrupada em Exposição,
   Operação e Configuração. IBM Plex Sans em tudo, Mono só em identificadores. Sem sombras
   nem gradientes; cantos de 2 px só em controlos; a cor marca prioridade, prazo ou estado.
   A Serif fica nos PDF e no ecrã de entrada.
2. A página inicial passa a ser a visão geral: veredicto, indicadores, fila de correção,
   prazos, atividade e ativos mais expostos. Usa só as respostas da API que já existiam e
   não mostra números se a lista de achados falhar. Sem nenhum scan concluído, mostra o
   assistente do primeiro scan.
3. Cada página tem a composição do seu trabalho: Achados é uma tabela densa com pesquisa e
   filtros; Ativos edita-se na linha; Scans junta histórico e pedido. Abaixo de 1440 px
   (Achados) e de 700 px (as outras), as linhas recompõem-se em vez de deslizarem na
   horizontal: a ação nunca se separa do achado a que pertence.
4. A API ganha, sem mudar nada do que existia: `kev`, `epss` e `cvss` só de leitura na
   lista de achados, e `GET /v1/orgs/{org_id}/report-superficie.pdf` (viewer ou superior,
   auditado como `export.superficie`). A prioridade e a pontuação não mudam.
5. Três relatórios com públicos diferentes: executivo (direção), técnico (quem corrige) e
   superfície de ataque (inventário). Todos têm capa, índice com páginas, cabeçalho, rodapé
   e paginação. Uma linha de tabela, um bloco de código ou uma ficha de correção que caiba
   numa página nunca é partido; os cabeçalhos das tabelas repetem-se.
6. O relatório técnico tem uma ficha por problema, com as receitas da ADR 0046 e as
   referências ISO, NIS2 e NVD. Mostra no máximo 40 fichas, por ordem de prioridade, e diz
   quantas ficaram de fora. As provas continuam fora do documento.
7. O relatório da superfície só conta como à vista o que o último scan concluído a cada
   nome voltou a ver. A base de dados guarda também serviços já fechados; esses saem das
   contas e do inventário e ficam em "Não visto no último scan". Um alvo que não respondeu
   ou um scan falhado não muda nada, a mesma regra dos achados corrigidos (ADR 0015).
8. Nenhuma dependência nova. A única fonte acrescentada é a IBM Plex Sans Medium, do mesmo
   commit das outras.

## Consequências
- `tools/painel-preview/` mostra o painel e gera os PDF com dados fictícios. Não vai nas
  imagens nem altera o produto.
- Quem automatizava o painel pelo elemento `header` tem de usar `aside.rail` (foi o caso
  do teste de browser do laboratório).
- O relatório técnico fica mais longo: cerca de 9 páginas para 13 achados e 23 para 170.
