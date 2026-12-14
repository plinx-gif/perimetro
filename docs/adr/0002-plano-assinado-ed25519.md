# ADR 0002: Planos de execução assinados com Ed25519 e key_id

- Estado: Aceite (14/12/2026)

## Contexto
Se a API ou uma mensagem na fila pudessem dizer diretamente a um scanner o que analisar,
um componente comprometido conseguiria apontar os scanners a terceiros.

## Decisão
Só o Orquestrador emite planos. Cada plano é assinado com Ed25519 e contém `key_id`,
`job_id`, `org_id`, âmbito, alvos com IP fixado e ferramentas permitidas por alvo,
parâmetros aprovados (ritmo, portas, tags e versão dos templates) com tetos rígidos,
`issued_at`, `expires_at` (máximo 2 h) e `nonce`. Formato do token:
`<key_id>.<payload>.<assinatura>`, com o `key_id` também dentro do payload assinado.

## Consequências
- Os workers só têm chaves públicas: um worker comprometido não forja planos.
- Rotação: o keyring aceita várias chaves públicas durante a transição; revogar é retirar
  a chave do keyring.
- A assinatura prova origem e integridade, não autorização efetiva. Não trava um
  Orquestrador comprometido que emita um plano abrangente. Por isso o worker revalida
  alvos e tetos, e o replay é travado pelo `nonce` (Redis `SET NX EX`).
- A chave privada vive só no Orquestrador, fora da zona de scan (Docker secret no MVP;
  HSM ou KMS quando houver instância multi-cliente).
