# ADR 0045: Criticidade e dono por ativo, decisões sobre achados com prazo

- Estado: Aceite (17/12/2026).

## Contexto
Até à v1.3.0 a prioridade P1-P4 vinha só do motor (KEV, EPSS, CVSS, confiança) e o termo
`asset_criticality` estava fixo em 0,5. Um P2 no servidor de testes e um P2 na loja online
tinham o mesmo prazo. O estado `risco_aceite` existia, mas nada o punha nem o tirava:
quem aceitava um risco não ficava registado, nem porquê, nem até quando. Em ISO 27001
(6.1.3 e A.5.9) e NIS2 (art. 21.º) a aceitação do risco residual exige um responsável
identificado e revisão periódica.

## Decisão
1. Tabela `asset_context` (org, nome): criticidade `baixa`, `normal` ou `alta` e dono
   (texto livre, até 200 caracteres). Só o administrador a muda, e só para nomes dentro
   dos domínios da organização. Tudo vai para a auditoria.
2. A prioridade efetiva calcula-se na BD, num gatilho `BEFORE INSERT OR UPDATE OF tier`
   em `findings`: o valor escrito fica em `tier_base` (a prioridade do motor) e `tier`
   passa a ser a contextual. Criticidade alta sobe um nível, baixa desce um. Um achado no
   KEV nunca desce. Assim, o processador, o intel e o re-teste continuam a escrever só a
   prioridade do motor, e ninguém se pode esquecer do contexto. O porquê da mudança fica
   no `rationale` (uma frase, substituída e não acumulada). Mudar a criticidade de um nome
   recalcula logo os achados desse nome; os prazos P1-P4 (ADR 0039) seguem a prioridade
   efetiva.
3. Tabela `finding_decisions`, só de acrescentar: tipo (`risco_aceite` ou
   `falso_positivo`), justificação (10 a 2000 caracteres), quem decidiu, quando e, no
   risco aceite, a data em que expira (obrigatória, no máximo um ano). O papel da
   aplicação só pode inserir e terminar decisões (`ended_at`, `ended_reason`): não as
   reescreve nem apaga. Uma decisão em vigor por achado (índice único parcial).
4. Só o administrador decide ou revoga (`POST`/`DELETE .../findings/{id}/decision`). O
   analista vê a decisão, quem a tomou e até quando. Quem decide é o aprovador; não há
   segundo aprovador porque numa PME o administrador costuma ser a mesma pessoa.
5. O orquestrador, no ciclo de 60 s, termina as aceitações expiradas
   (`ended_reason = expirou`), volta a pôr o achado em aberto e regista
   `finding.aceitacao_expirou` na auditoria. A reabertura volta a contar o prazo.
6. O CSV ganha `criticidade`, `dono`, `justificacao` e `aceite_ate`; a justificação passa
   pelo `csv_safe` como qualquer outro texto. O painel tem o separador Ativos e, nos
   achados, a seta de subida/descida com o motivo, o dono e o formulário de decisão.

## Consequências
- A prioridade mostrada deixa de ser só técnica. `tier_base` mantém a do motor para quem
  a quiser comparar (API e auditorias).
- Um administrador comprometido pode esconder achados com aceitações de um ano; fica,
  contudo, o registo de quem foi e porquê, e as aceitações caducam sozinhas.
- Testes com BD real em tests/test_asset_context.py: papéis, validação do prazo, decisão
  dupla, revogação, imutabilidade, expiração, isolamento entre organizações, todos os
  escritores passam pelo contexto e CSV. Testes do painel em Findings.test.tsx e
  Ativos.test.tsx.
