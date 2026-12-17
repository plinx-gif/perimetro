# ADR 0039: prazos por prioridade e resumo mensal

- Estado: Aceite (17/12/2026).

## Contexto
Os prazos de correção por prioridade (P1 3 dias, P2 7, P3 30, P4 90) existiam no
cálculo da prioridade, mas ninguém os via. Um serviço contratado por uma PME tem de
mostrar o que está atrasado e de dar notícias sem que o cliente tenha de as pedir.

## Decisão
1. O prazo de um achado em aberto é calculado na leitura, nunca guardado: desde que o
   achado abriu (primeira vez visto ou a última reabertura) mais os dias da prioridade
   atual. Duas funções SQL fazem a conta, `perimetro.tier_deadline` e
   `perimetro.finding_opened_at` (migração 0015), e um teste garante que dão os mesmos
   dias que `TIER_DEADLINE_DAYS`.
2. Se a prioridade subir (por exemplo, a CVE entrou no KEV), o prazo encurta, mas
   continua a contar desde que o achado abriu, porque a exposição já existia. É a
   mesma lógica das datas-limite da CISA para o KEV. Por isso, um achado pode passar
   logo a estar fora do prazo.
3. Risco aceite, falso positivo e corrigido não têm prazo: são decisões de pessoas ou
   problemas fechados.
4. A API (lista e detalhe dos achados) passa a dar `aberto_desde`, `prazo`,
   `prazo_ultrapassado`, o nome e a porta. O painel mostra o prazo de cada achado e
   quantos estão fora do prazo. O CSV ganha as colunas `prazo` e `fora_do_prazo` no fim,
   e o relatório executivo diz quantos problemas passaram o prazo.
5. Resumo mensal pelos canais de alerta que já existem (email e webhook), sem canal novo:
   - o serviço de alertas põe na caixa de saída, uma vez por hora (é idempotente), o
     resumo do mês anterior para cada canal ativo que já existia nesse mês;
   - `alert_deliveries.period` identifica o mês, com UNIQUE (organização, canal, mês);
     uma entrega tem sempre uma só origem (scan, KEV ou mês);
   - a lista das organizações com canais ativos vem de uma função SECURITY DEFINER que
     só devolve ids. A entrega em si é escrita e lida na transação RLS da organização;
   - o conteúdo é montado no envio: achados em aberto por prioridade, quantos estão fora
     do prazo (e quais, até 50), novos, reabertos e corrigidos no mês e o tempo mediano
     até à correção. Com as mesmas novas tentativas, auditoria e proteções de SSRF dos
     outros alertas (ADR 0018).

## Consequências
- O cliente vê em cada achado o que tem de corrigir até quando, e recebe o resumo todos
  os meses sem ninguém o pedir.
- Um canal com o limiar P1 também recebe o resumo mensal: é uma mensagem por mês, e
  quem não a quiser desativa o canal ou cria outro.
- As consultas fazem um subselect por achado para a última reabertura, servido por um
  índice parcial. Com o teto de 500 linhas da lista não pesa.
