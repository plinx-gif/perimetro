# ADR 0032: Identidade visual própria nos relatórios e no painel

- Estado: Aceite (17/12/2026); o painel e a composição dos PDF foram revistos pela ADR 0051. Substitui o ponto 4 da ADR 0022 e troca a JetBrains Mono
  pela IBM Plex Mono. O escritor de PDF e a gramática de operadores não mudam.

## Contexto
A ADR 0022 deu aos relatórios fontes a sério e uma paleta, mas o resultado continuava a
parecer um modelo genérico: tons de ardósia copiados tal e qual da paleta do Tailwind,
rótulos em maiúsculas monoespaçadas com `//`, secções numeradas `01.`, uma fila de
quatro cartões de indicadores iguais e barras coloridas à esquerda de cada bloco. É o
aspeto que hoje se associa a páginas geradas por IA, e não o de um relatório que uma
PME pague para receber.

## Decisão
1. Uma só família tipográfica, IBM Plex, do mesmo commit fixo: Serif SemiBold para
   títulos e números, Sans para o texto, Mono só para identificadores (CVE, IP, porta,
   regra). A JetBrains Mono sai. Continua tudo com SHA-256 fixado e licença OFL (as
   três pastas da Plex têm o mesmo `LICENSE.txt`, byte a byte).
2. Paleta própria: grafite quente (`#1a1d21`), papel (`#f5f3ef`), linhas cinza quente
   e uma cor de marca, verde petróleo (`#0e5a52`), que só aparece na marca, nos
   corrigidos e no foco do teclado.
3. Prioridades com cores validadas pelo validador de paletas (faixa de luminosidade,
   croma, separação para daltonismo e contraste) em claro (P1 `#a3161b`, P2 `#c27c0e`,
   P3 `#2563a8`, P4 `#8c9199`) e com passos próprios em escuro, contra `#15171a`. A
   cor nunca vai sozinha: há sempre um quadrado com a cor e o texto P1 a P4 em tinta.
4. Marca: um quadrado aberto num canto (o perímetro) e um ponto do lado de fora (o que
   ficou exposto). No PDF é feita com cinco retângulos, por isso não precisa de imagens
   nem de operadores novos; no painel é o mesmo desenho em SVG.
5. Composição: títulos serifados em minúsculas com um traço curto por cima, ficha do
   documento (organização, data, âmbito), número principal grande ao lado de uma barra
   segmentada por prioridade, ações como linhas de tabela, datas por extenso ("15 de
   dezembro de 2026") e números com vírgula decimal.
6. Gráficos: o relatório executivo passa a ter um gráfico de colunas divergentes por
   scan (novos e reabertos acima do eixo, corrigidos abaixo, mesma escala) com o valor
   escrito em cada coluna. O técnico e o painel têm a barra segmentada por prioridade.
   No painel a barra é SVG com larguras em atributos, porque a CSP proíbe estilos
   inline.
7. O relatório técnico deixa a tabela de texto monoespaçado alinhado com espaços: cada
   célula é posicionada na sua coluna e cortada pela largura real da fonte.

## Consequências
- O PDF passa de três para quatro fontes embutidas e cresce para cerca de 370 KB.
- A gramática de operadores continua a ser só texto, retângulo e linha; os testes de
  injeção não mudaram. Os testes de layout passaram a ler a posição de cada texto.
- A frase de cada ação deixa de repetir "exploração confirmada": isso passa a ser uma
  etiqueta do grupo, calculada a partir de todos os achados e não só do primeiro.
