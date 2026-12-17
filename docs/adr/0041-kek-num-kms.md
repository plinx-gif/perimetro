# ADR 0041: KEK num KMS (Transit do OpenBao ou do Vault)

- Estado: Aceite (17/12/2026).

## Contexto
A cifra de envelope (ADR 0008) protege as provas de um dump da BD, mas a KEK vive num
ficheiro do anfitrião (ADR 0020). Quem tiver o disco do anfitrião e a BD tem tudo. Um
cliente pagante pergunta onde estão as chaves; "num ficheiro ao lado" não é a resposta
que se quer dar.

## Decisão
1. A KEK passa a ser uma interface (`Kek`: embrulhar e desembrulhar a DEK de uma
   organização). A KEK local continua a existir e a ser a opção por omissão.
2. Nova implementação no motor Transit do OpenBao (MPL-2.0, sob a Linux Foundation) ou
   do HashiCorp Vault, que têm a mesma API (`core/vault.py`):
   - a KEK nunca sai do KMS: o processador envia a DEK e recebe-a embrulhada;
   - a chave é "derived" e o contexto de cada pedido é a organização: uma DEK copiada
     para outra organização não desembrulha, como o AAD da KEK local;
   - só https (http apenas no laboratório, com duas variáveis explícitas), CA própria,
     sem redirecionamentos, sem proxy do ambiente, timeout e teto de resposta; o token é
     lido de um ficheiro a cada pedido (o agente do KMS renova-o) e nunca aparece em
     mensagens nem no repr;
   - erros de rede, 5xx e 429 são "KMS indisponível": o processador tenta de novo, como
     com a BD em baixo. 4xx (ciphertext adulterado, token sem permissão) é erro de cifra.
3. Formato em `tenant_keys.wrapped_dek`: 1.º byte 0x01 (local, 61 bytes) ou 0x02 (KMS,
   ciphertext do Transit em ASCII). A BD recusa qualquer outra coisa (migração 0017).
4. Passagem e rotação sem reescrever as provas:
   - `db.cli migrate-kms` re-embrulha cada DEK da KEK local no KMS, com a mesma
     verificação do `rotate-kek` (o resultado tem de abrir antes de ser gravado);
   - depois de rodar a chave no KMS, `db.cli rewrap-kms` usa o `rewrap` do Transit: a
     DEK passa para a versão nova sem sair do KMS.
5. `deploy/compose.kms.yaml` (overlay opcional) liga só o processador ao KMS, por uma
   rede que o operador cria. A zona core continua sem saída para a Internet.
6. Provas: testes com um Transit falso com as mesmas regras (contexto, versões, rewrap,
   token, falhas) e com a BD real (passagem, rotação, retentativas do processador), e um
   teste contra um OpenBao real (2.7.3, fixado por digest) que corre no CI.

## Consequências
- Quem tiver o disco do anfitrião e a BD já não tem as provas: falta-lhe o KMS. O token
  revoga-se no KMS, e cada uso fica na auditoria dele.
- O processador faz um pedido ao KMS por mensagem processada. Com o volume de uma PME
  não pesa; uma cache de DEK em memória fica para quando fizer falta.
- Com o KMS em baixo, os resultados de scan esperam (e acabam por falhar o scan, como com
  a BD em baixo). A API, o painel e os relatórios não dependem do KMS.
- TPM 2.0 fica de fora: prende a KEK a uma máquina, o que complica backups e réplicas, e
  o OpenBao pode usar o TPM ou um HSM por baixo se o operador quiser.
