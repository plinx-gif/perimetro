# ADR 0053: Prova técnica no painel sem dar a KEK à API

- Estado: Aceite (22/12/2026). Completa as ADR 0008, 0012 e 0052.

## Contexto
Um achado dizia "confirmado por um teste com prova", mas o painel não mostrava a prova. Quem
corrige precisa dela: o endereço testado, o template, o que foi observado. As provas estão
cifradas por organização (ADR 0008) e só o processador lê a KEK. A API é o serviço que recebe
pedidos vindos da Internet. Dar-lhe a KEK resolvia o ecrã em dez linhas, e fazia de uma falha
na API uma leitura de todas as provas de todas as organizações.

## Decisão
1. A KEK continua só no processador. `POST /v1/orgs/{org}/findings/{id}/evidence` gera um par
   X25519 que só existe em memória durante o pedido, grava a chave pública em
   `evidence_requests` e espera até 8 segundos. O processador decifra, sela para essa chave
   (`core/sealed.py`, o mesmo formato dos webhooks) e grava. A API abre, apaga o conteúdo
   selado e responde.
2. O contexto da selagem inclui o pedido, a organização e o achado. Copiado para outra linha,
   não abre. Um dump da tabela não abre nada, porque as chaves privadas nunca são gravadas.
3. Papel mínimo `analyst`. Quem só vê sabe que há prova, não o que diz. O processador volta a
   confirmar o papel na BD, em vez de confiar na API.
4. Tudo na auditoria: a API regista o pedido (com o IP) e o processador regista a abertura ou
   a recusa, na mesma transação em que entrega a prova.
5. Até 60 provas por hora e por organização. O papel da aplicação não pode escolher a data do
   pedido nem apagar linhas, por isso o limite não se contorna por aí.
6. Conteúdo selado que ninguém recolheu é apagado ao fim de um minuto, e a linha ao fim de 24
   horas.
7. A resposta só leva campos conhecidos, limpos e truncados. Os valores extraídos já são
   mascarados antes de serem guardados (`redact`) e o painel mostra-os como texto.
8. É um POST e exige um clique: abrir a página de um achado não abre a prova.
9. CSV e PDF continuam sem provas (ADR 0012).

## Alternativas rejeitadas
- KEK montada na API: mais simples, mas perde a separação da ADR 0008.
- Decifrar no browser: obrigava a gerir chaves por utilizador.
- Pedido direto da API ao processador por HTTP: abria uma porta no processo que tem a KEK. Pela
  BD, que ambos já usam, não há ligação de rede nova.

## Consequências
- Uma API comprometida passa a poder pedir provas em nome de um analista, uma a uma, até ao
  limite e com registo. Antes não podia pedir nenhuma. É o custo de as mostrar.
- A API e o processador usam o mesmo papel na BD. Quem controlar a API pode marcar pedidos como
  respondidos, mas não consegue decifrar.
- O processador consulta a BD duas vezes por segundo. Parado o processador, o painel responde
  503 e explica.
- Achados de DNS, de produto de borda e de origem exposta não têm prova guardada, e o painel
  di-lo.
