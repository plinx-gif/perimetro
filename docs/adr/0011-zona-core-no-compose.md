# ADR 0011: Zona core no Compose (API, orquestrador, processador, PostgreSQL)

- Estado: Aceite (14/12/2026).

## Decisão
1. **Redes.** `core` (interna, sem saída): PostgreSQL e serviços core. `core-dns`
   (interna): API e orquestrador consultam o resolver para TXT e planeamento.
   `scan-broker`: orquestrador e processador falam com o broker de scan. `edge`: só a
   API, para o proxy (passo 6). Os workers nunca estão em `core`; o teste ponta a ponta
   prova, a partir de um worker, que BD, API, processador e o resolver core não
   respondem (descartado pelo nftables: destinos privados).
2. **Segredos por serviço** (Docker secrets, nunca variáveis de ambiente):
   KEK só no processador (dono 10001, 0400); chave de assinatura só no orquestrador;
   palavra-passe do superutilizador só no PostgreSQL e no `db-init`; API só com a
   palavra-passe do papel da aplicação. Testado em `tests/test_compose_policy.py`.
3. **db-init** (one-shot, idempotente): papéis, BD e migrações como dono. A API, o
   orquestrador e o processador só arrancam depois de ele terminar com sucesso e
   recusam arrancar se a BD violar a ADR 0005.
4. **Orquestrador e processador separados** e com utilizadores próprios no broker: o
   orquestrador escreve nas filas e lê confirmações do egress; o processador só retira
   resultados. Nenhum dos dois expõe portas.
5. **PostgreSQL** oficial fixado por digest, sem o gosu (CVE-2025-68121; inútil a correr
   já como utilizador 70), rootfs read-only, SCRAM-SHA-256,
   checksums de dados e registo de ligações.

## Riscos residuais
- O papel `perimetro_app` é partilhado pela API, orquestrador e processador (com RLS e
  funções estreitas). Um papel por serviço fica para depois do MVP.
- Tráfego na rede `core` sem TLS (rede interna do anfitrião). Para BD remota, TLS
  obrigatório (`sslmode=verify-full`).
- Um resultado perdido deixa o scan em `running` até 3 h; depois passa a `failed`.
