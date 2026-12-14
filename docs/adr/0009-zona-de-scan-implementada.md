# ADR 0009: Zona de scan: broker com ACL, controlador de egress e resolver recursivo

- Estado: Aceite (14/12/2026). Substitui o ponto 3 da ADR 0006.

## Contexto
A fase 1c implementou a zona de scan. Durante a implementação confirmou-se que um
resolver "que só responde aos nomes do plano ativo" (ADR 0006, ponto 3) obrigaria a dar
ao controlador acesso de escrita ao Unbound (unbound-control) por cada plano, o que
acrescenta um segundo canal privilegiado sem reduzir o risco principal: quem decide para
onde o tráfego vai é o nftables, não o DNS.

## Decisão
1. **Broker de scan separado** (Redis 8, rede interna `scan-broker`, sem portas
   publicadas), com ACL por papel: `default off`; cada papel com `-@all` e só os
   comandos e chaves de que precisa. Nenhum papel tem CONFIG, KEYS, FLUSHALL, EVAL,
   SUBSCRIBE, MONITOR, ACL ou DEBUG. Os workers não conseguem escrever na fila do egress
   nem forjar confirmações.
2. **Controlador de egress** na rede do anfitrião, sem socket Docker, sem BD e só com o
   utilizador `egress` do broker. Corre como utilizador sem privilégios; só o binário
   `nft` tem `CAP_NET_ADMIN` (capability de ficheiro). Por isso este serviço não usa
   `no-new-privileges`, e a imagem não tem binários setuid/setgid. Verifica a assinatura de cada plano por
   conta própria e aplica os IP num lote nftables atómico, com expiração igual à do
   plano. O Orquestrador só envia passos aos workers depois da confirmação do egress.
3. **Resolver recursivo endurecido** (Unbound) em vez do resolver por plano: só responde
   às redes da zona de scan, remove respostas com endereços não públicos
   (`private-address`, proteção contra rebinding), valida DNSSEC e limita taxa. A
   garantia "só IP do plano" fica no nftables (allowlist) e na revalidação do worker.
4. A tabela nftables passa a ter também uma cadeia `input`: os contentores da zona de
   scan não falam com o anfitrião.

5. **Sem Celery na zona de scan** (desvio à ADR 0001): as filas são listas Redis com
   mensagens JSON validadas por Pydantic. O Celery exigiria permissões de broker muito
   mais largas (vários comandos e chaves), incompatíveis com a ACL por papel. O Celery
   continua previsto para tarefas internas do núcleo (rede core).
6. **Revisão de fecho da fase 1** (14/12/2026): limite de 1 scan ativo por IP a cada
   24 h aplicado no egress, independente da organização; revogação de planos (kill
   switch) que retira os IP e é verificada pelo worker antes de cada alvo; planos em
   modo lab só aceites com `PERIMETRO_ALLOW_LAB=1` local; workers recriados a cada 50
   tarefas; broker com AOF para que nonces, revogações e limites sobrevivam a reinícios.

## Consequências e risco residual
- Teste de worker comprometido em contentores reais no CI (`deploy/tests/`): 38
  tentativas de fuga, todas têm de falhar e aparecer nos contadores nftables.
- A allowlist é partilhada entre planos em execução ao mesmo tempo: um worker
  comprometido alcança IP autorizados por outro plano válido nessa janela (nunca IP sem
  plano). Mitigação prevista: conjuntos `ip saddr . ip daddr` por worker (fase 2).
- A comunicação entre contentores na bridge `br-perim-scan` está ativa (o resolver tem
  de ser alcançável); os workers não expõem portas.
- O controlador de egress consegue alterar o nftables do anfitrião através do `nft`:
  é o componente mais sensível da zona de scan e tem de ser revisto como tal.
