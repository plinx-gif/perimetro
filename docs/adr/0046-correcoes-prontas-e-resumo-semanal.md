# ADR 0046: Correção pronta por achado e resumo semanal com três ações

- Estado: Aceite (17/12/2026).

## Contexto
A revisão externa (docs/projeto/revisao-externa-v1.4.md) notou que uma PME sem equipa de
segurança lê "HSTS em falta" ou "DMARC sem proteção" e não sabe o que fazer a seguir. O
resumo mensal (ADR 0039) diz o que está em aberto, mas não por onde começar, e um mês é
tempo demais para um P1 ou P2.

## Decisão
1. Catálogo de correções em `src/perimetro/reports/remediation.py` (módulo puro, sem rede
   nem BD): para cada regra, a ação numa frase e receitas por plataforma (Caddy, nginx,
   Apache, DNS em formato de zona, ou passos gerais). As CVE têm uma correção genérica
   (atualizar ou retirar da Internet) e as do KEV uma urgente (corrigir hoje e procurar
   sinais de intrusão). Uma regra sem receita devolve `None`: não se inventa uma.
2. Os nomes entram por substituição literal de `{host}` e `{dominio}`, nunca com
   `str.format`, para não mexer nas chavetas do nginx e do Caddy. Os nomes já vêm
   validados da BD; o painel mostra o texto como texto (React) e o email é texto simples.
3. As receitas são conservadoras e dizem o passo seguinte: CSP primeiro em Report-Only,
   HSTS sem preload, DMARC em `p=none` com relatórios, MTA-STS em `mode: testing`, CAA
   com aviso para incluir todas as autoridades em uso.
4. O CI valida cada receita com os servidores reais (`deploy/tests/correcoes.sh`, no job
   do IdP): `caddy validate` com a imagem do próprio Perímetro, `nginx -t` e `httpd -t`
   com imagens fixadas por digest, a correr sem rede, sem root, sem capacidades e só de
   leitura; zonas DNS com o parser do dnspython; comandos com `bash -n`. Um teste garante
   que todas as regras com mapeamento ISO 27001/NIS2 (ADR 0037) têm correção.
5. `GET .../findings/{id}` passa a ter `correcao` (título, receitas, nota). No painel, o
   botão "Como corrigir" abre a correção na linha do achado, com "Copiar" por receita.
   Está disponível para todos os papéis: ler a correção não muda nada.
6. Resumo semanal pelos canais de alerta (mesmo mecanismo do mensal):
   `alert_deliveries.week` é a segunda-feira da semana ISO (migração 0019), com UNIQUE
   (organização, canal, semana) e a regra de uma só origem por entrega. Um canal criado
   a meio da semana recebe o primeiro resumo na segunda-feira seguinte.
7. As três ações agrupam os achados em aberto pelo que se corrige de uma vez (a mesma
   CVE ou regra, em vários nomes) e ordenam-se por: fora do prazo, prioridade efetiva
   (com a criticidade do ativo, ADR 0045), KEV e pontuação. Cada ação leva o título da
   correção, até cinco nomes e quantos mais há. O resumo traz também os números da semana
   anterior (novos e corrigidos) e quantos estão fora do prazo.

## Consequências
- O cliente recebe todas as segundas-feiras uma lista curta do que fazer, e no painel a
  configuração pronta para cada achado.
- As receitas envelhecem (versões de servidores, portais dos fornecedores). A validação
  no CI apanha a sintaxe; o conteúdo revê-se a cada versão.
- Um canal com o limiar P1 também recebe o semanal, como já acontece com o mensal.
- Testes: tests/test_remediation.py (catálogo), tests/test_weekly.py (fila, ordem e
  agrupamento das ações, email, auditoria), tests/test_asset_context.py (API) e
  Findings.test.tsx (painel).
