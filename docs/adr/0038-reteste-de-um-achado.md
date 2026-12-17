# ADR 0038: re-testar um achado só

- Estado: Aceite (17/12/2026).

## Contexto
Quando o cliente corrige um problema quer confirmar logo, não esperar pelo scan
agendado. Pedir um scan completo ao domínio inteiro gasta tempo e o limite diário, e o
resultado obriga a procurar o achado nas diferenças do scan.

## Decisão
1. `POST /v1/orgs/{org}/findings/{id}/retest` (papel analyst) põe na fila um scan normal,
   limitado ao nome do achado: o do ativo, nos achados de serviço; o do próprio achado ou,
   se não for um nome válido (SPF, DMARC), o domínio, nos achados de domínio. As
   verificações de DNS correm sempre com o scan.
2. O re-teste não tem caminho próprio no orquestrador nem nos workers. Passa pelas mesmas
   regras de qualquer scan: domínio verificado (409), TXT revalidado antes do plano,
   política de rede, plano assinado, limite diário da organização (429) e um scan ativo
   por domínio (409). Assim não abre uma porta nova para contornar nenhuma delas.
3. `scan_jobs.retest_of` liga o scan ao achado (migração 0014). Apagar o achado (por
   exemplo, pela retenção) não apaga o scan: a ligação fica a NULL.
4. O resultado lê-se do que o scan já regista (ADR 0015), sem estado novo:
   - `corrigido`: o scan deu o achado por corrigido (a ferramenta de origem analisou o
     alvo e não o voltou a ver);
   - `continua`: o scan voltou a ver o achado;
   - `inconclusivo`: o scan acabou sem uma coisa nem outra (alvo sem resposta, passo
     falhado ou nome que deixou de resolver). Nunca se conclui "corrigido" daqui;
   - `em_curso`: o scan ainda não acabou.
5. `GET /v1/orgs/{org}/findings/{id}` e a lista de achados mostram o último re-teste. O
   painel tem o botão "Re-testar" para analyst e admin, e o pedido fica na auditoria
   (`finding.retest`, com o achado e o nome).

## Consequências
- O cliente confirma uma correção em minutos, e a confirmação é a mesma prova que um
  scan agendado daria (diferenças entre scans e auditoria).
- Cada re-teste conta para o limite diário. É de propósito: um re-teste é um scan
  ativo a um alvo do cliente.
- Um re-teste analisa o nome inteiro, não só a porta do achado. Pode encontrar achados
  novos nesse nome, que entram nas diferenças e nos alertas como em qualquer scan.
