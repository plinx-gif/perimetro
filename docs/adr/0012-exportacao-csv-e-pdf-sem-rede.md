# ADR 0012: Exportação CSV e relatório PDF sem rede

- Estado: Aceite (14/12/2026). As fontes base foram trocadas por fontes embutidas na ADR 0022.
- Substitui: a proposta da especificação de gerar o PDF com WeasyPrint num contentor
  sem rede e com `url_fetcher` bloqueado.

## Contexto
Os achados contêm texto controlado por quem gere o alvo (banners, produtos, versões,
nomes de regras). Esse texto acaba numa folha de cálculo e num PDF abertos pelo
cliente. Os riscos conhecidos são a injeção de fórmulas (CSV), o SSRF e a leitura de
ficheiros locais em geradores HTML→PDF (`<img src>`, `@import`, `file://`), e a
injeção de operadores ou objetos PDF (JavaScript, ações de abertura, ligações).

## Decisão
1. CSV (`reports/csv_export.py`): biblioteca padrão, `QUOTE_ALL`, separador `;`
   e BOM UTF-8 (o Excel em português abre-o sem assistente). Todos os campos,
   incluindo o cabeçalho, passam por `csv_safe` (prefixos `= + - @ TAB CR` e as
   variantes de largura total recebem `'`).
2. PDF com um escritor próprio (`reports/pdf.py`, cerca de 250 linhas), em vez de
   um motor HTML→PDF. Só produz texto com as 4 fontes base (Helvetica e Courier, sem
   embutir), sem imagens, anotações, ligações, ações, JavaScript, formulários ou
   ficheiros embutidos. Sem HTML, CSS ou URLs não há nada que possa ir buscar
   recursos: o SSRF deixa de ser uma classe de risco a controlar e passa a não
   existir neste componente. O módulo só importa a biblioteca padrão (`zlib`) e o
   teste `test_report_modules_import_nothing_that_can_reach_the_network` falha se
   alguém acrescentar um import fora da lista permitida.
3. Strings PDF seguras: cada valor passa por `clean_text`, os controlos (incluindo
   CR e LF) são trocados por espaço na serialização, o texto é convertido para WinAnsi
   (o que não existe fica `?`) e `\`, `(` e `)` são escapados. Os testes tokenizam o
   conteúdo gerado com payloads de injeção e confirmam que cada texto é exatamente
   `BT Tf Td Tj ET`, sem operadores a mais.
4. API: `GET /v1/orgs/{org}/findings.csv` e `GET /v1/orgs/{org}/report.pdf`, papel
   `viewer` (os mesmos dados que já pode ler), dentro da transação RLS da
   organização. Cada exportação fica na auditoria (`export.csv`, `export.pdf`). O nome
   do ficheiro é fixo (só a data): nenhum dado do tenant entra em cabeçalhos HTTP.
   Limites: 10 000 linhas no CSV e 2 000 no PDF, com aviso de truncagem. Medido:
   cerca de 0,12 s para um PDF de 2 000 linhas e 0,17 s para um CSV de 10 000.
5. As provas nunca são exportadas: estão cifradas (ADR 0008) e podem conter dados
   do alvo. Ficam só no detalhe de cada achado.

## Alternativas rejeitadas
- WeasyPrint num contentor sem rede: funciona, mas traz cerca de 15 dependências
  nativas (Pango, Cairo, HarfBuzz) para o processo, exige mais um contentor e um
  canal para lhe passar dados, e a segurança depende de configurar bem o
  `url_fetcher` e de o motor não ter bugs de parsing. Melhor aspeto gráfico, mas mais
  superfície de ataque do que o relatório precisa.
- ReportLab: dependência grande para o que é uma tabela de texto.

## Riscos residuais
- O PDF é aberto num leitor do cliente. Só contém texto e fontes base, o que reduz ao
  mínimo o que um leitor vulnerável tem de interpretar, mas os valores continuam a
  ser escolhidos por quem gere o alvo.
- Caracteres fora do WinAnsi (por exemplo, nomes IDN em Unicode) aparecem como `?`
  no PDF. O CSV mantém o texto completo.
- Um ficheiro exportado sai do controlo da plataforma. A auditoria regista quem o
  descarregou; a classificação "Confidencial" está no rodapé de cada página.
- Sem limite de exportações por utilizador na API; o limite de pedidos fica no proxy
  (passo 6).
