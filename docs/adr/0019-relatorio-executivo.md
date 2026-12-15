# ADR 0019: Relatório executivo

- Estado: Aceite (15/12/2026).

## Contexto
O relatório técnico (ADR 0012) é uma tabela de achados. Serve a quem corrige, não a
quem decide. A gestão de uma PME quer saber três coisas: se está pior ou melhor, o que é
urgente, e o que pedir à equipa ou ao fornecedor.

## Decisão
1. Novo endpoint `GET /v1/orgs/{org}/report-executivo.pdf` (viewer ou acima), com
   registo na auditoria (`export.executivo`).
2. Conteúdo:
   - situação atual: problemas em aberto por prioridade, quantos estão na lista KEV,
     ativos afetados e corrigidos nos últimos 30 dias, com uma frase de veredicto;
   - as 10 ações principais: os achados em aberto agrupados pela mesma correção (a
     mesma CVE ou a mesma regra). Cada ação tem a pior prioridade do grupo e a lista
     de ativos (até 4, depois "e mais N"). Ordem: prioridade, pontuação e número de
     ativos que a ação resolve;
   - evolução: os últimos 8 scans terminados, com novos, reabertos e corrigidos
     (ADR 0015).
3. As frases das ações são fixas no código, por regra conhecida. Para uma CVE, o texto
   junta o produto detetado (limpo) e a CVE. Nada do que vem do alvo é interpretado.
4. Mesmo escritor de PDF só de texto do relatório técnico: sem rede, sem ficheiros,
   sem conteúdo ativo, valores limpos e escapados. Os testes de injeção de operadores
   PDF e de estrutura correm também sobre este relatório.

## Riscos residuais
- O agrupamento por CVE ou regra não sabe que duas CVE se corrigem com a mesma
  atualização: podem aparecer como duas ações.
- O texto corrido é quebrado por número de caracteres e não pela largura real da
  Helvetica. Com nomes muito largos, uma linha pode ficar perto da margem.
