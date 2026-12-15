# ADR 0016: Agendamento de scans

- Estado: Aceite (15/12/2026).

## Contexto
A superfície de ataque muda sem aviso: um subdomínio novo, uma porta aberta numa
manutenção, um certificado que expira. Um scan manual de vez em quando não chega. Mas
um agendamento é também um pedido de scan que corre sem ninguém a olhar, e não pode
servir para contornar as regras de um pedido manual.

## Decisão
1. Um agendamento por domínio (`scan_schedules`), com frequência diária, semanal ou
   mensal e a lista de nomes, validada contra o domínio verificado como num pedido
   manual. RLS forçada, como as restantes tabelas.
2. O orquestrador, a cada minuto, lê os ids dos agendamentos vencidos
   (`perimetro.due_schedules`, SECURITY DEFINER, devolve só ids) e trata cada um numa
   transação da organização:
   - bloqueia a linha com `FOR UPDATE SKIP LOCKED` e confirma que continua vencida, para
     que dois orquestradores não criem o mesmo scan (o índice de "um scan ativo por
     domínio" é a segunda barreira);
   - avança sempre a próxima execução, mesmo quando não cria o scan, para não tentar em
     ciclo; execuções perdidas com o orquestrador parado não são repetidas;
   - só cria o scan se o domínio continuar verificado, se quem gravou o agendamento
     continuar analyst ou admin, se não houver scan ativo e se o limite diário (20 por
     organização, o mesmo dos pedidos manuais) não estiver atingido.
3. O scan criado entra na fila normal: o planeador volta a consultar o TXT, a resolver
   os nomes e a assinar o plano. Nada no agendamento salta essas verificações.
4. Quem grava o agendamento passa a ser o responsável (`created_by`) e os scans correm
   em seu nome. O motivo de cada execução fica em `last_result` e na auditoria
   (`scan.agendado` ou `scan.agendado_saltado`).

## Riscos residuais
- Um mês conta como 30 dias, não como mês civil.
- O agendamento não tem janela horária própria: a primeira execução é 1 minuto depois
  de gravado e as seguintes mantêm essa hora.

## Provas
- `tests/test_schedules.py`: execução única, quatro orquestradores em paralelo sem
  duplicados, as cinco regras do ponto 2 (com mutantes), agendamentos parados ou futuros
  e RLS.
- `tests/test_api.py`: papéis, âmbito, IDOR e domínio por verificar.
- `deploy/tests/api_e2e.py`: o orquestrador real cria e corre o scan agendado.
