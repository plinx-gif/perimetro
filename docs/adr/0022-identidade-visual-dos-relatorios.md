# ADR 0022: Identidade visual dos relatórios com fontes embutidas

- Estado: Aceite (15/12/2026). Altera a ADR 0012 no ponto das fontes. O ponto 4 e a
  JetBrains Mono foram substituídos pela ADR 0032.

## Contexto
Os PDF usavam as quatro fontes base do PDF (Helvetica e Courier), sem cor nem
estrutura visual. Funcionavam, mas tinham ar de rascunho, e um relatório para a
administração tem de ser lido e levado a sério.

Foi proposto um estilo com IBM Plex Sans e JetBrains Mono, gerado a partir de HTML com
Jinja e WeasyPrint. A ADR 0012 rejeitou o WeasyPrint por trazer HTML, CSS e URL para
dentro do gerador. O estilo fica; o motor não.

## Decisão
1. Fontes: IBM Plex Sans (Regular e SemiBold) para o texto e JetBrains Mono para
   tabelas, identificadores e etiquetas. Os ficheiros vêm dos repositórios oficiais num
   commit fixo, estão em `src/perimetro/reports/fonts/` com as licenças, e o SHA-256 de
   cada um está fixado no código. Uma fonte trocada impede o arranque.
2. Licença: SIL OFL 1.1 nas três. Embutir em documentos é permitido e o `fsType` é 0.
   As fontes são embutidas inteiras e sem alterações: "Plex" é um nome reservado e uma
   versão reduzida contaria como versão modificada.
3. O escritor de PDF passa a embutir TrueType simples (`/FontFile2`, WinAnsi, tabela
   de larguras). As larguras vêm de um leitor TrueType mínimo, só com a biblioteca
   padrão, que verifica limites em todas as leituras. Continua sem HTML, sem CSS, sem
   URL e sem abrir ficheiros durante a geração: as fontes são lidas quando o módulo é
   importado.
4. Desenho: faixa de cabeçalho com o tipo de relatório e "CONFIDENCIAL", título,
   indicadores numa linha, secções numeradas, barra lateral com a cor da prioridade
   (P1 vermelho escuro, P2 âmbar, P3 azul, P4 cinzento), paleta em tons de ardósia e
   paginação no rodapé. O relatório executivo passa a A4 vertical; o técnico continua
   na horizontal por causa da tabela.
5. O escritor só emite três grupos de operadores: texto (`BT Tf rg Td Tj ET`),
   retângulo (`rg re f`) e linha (`RG w m l S`). Coordenadas e cores são números da
   paleta fixa; os dados do tenant só aparecem dentro de strings escapadas. Os testes
   de injeção verificam esta gramática em cada página.
6. Nenhum texto é gerado por IA: os textos vêm dos dados e de frases fixas no código.

## Consequências
- Cada PDF cresce para cerca de 320 KB, porque leva as fontes inteiras (comprimidas).
  Aceitável para um relatório; reduzir exigiria subconjuntos e esbarra no nome
  reservado da Plex.
- As fontes passam a ser conteúdo interpretado pelo leitor de PDF de quem abre o
  relatório. O risco é limitado por virem de origem oficial, com hash fixado, e nunca
  de dados do cliente.
- Copiar texto do PDF funciona pela codificação WinAnsi padrão; caracteres fora do
  WinAnsi continuam a aparecer como `?`, como antes.
