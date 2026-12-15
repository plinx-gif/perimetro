# ADR 0018: Alertas por email e webhook

- Estado: Aceite (15/12/2026).

## Contexto
Um scan agendado que encontra um problema novo não serve de nada se ninguém olhar para o
painel. É preciso avisar a equipa por email ou por webhook (Slack, Teams, um SIEM).

Um webhook configurado pelo cliente é, para o servidor, um pedido HTTP para um URL que
outra pessoa escolheu: SSRF clássico. Se o serviço que envia tiver rede para a BD, para o
serviço de metadados da cloud ou para a rede interna, um URL mal escolhido chega lá.

## Decisão
1. Caixa de saída na BD (`alert_deliveries`, migração 0009). O processador, na mesma
   transação que fecha o scan, cria uma entrega por canal ativo quando há achados novos
   ou reabertos com prioridade igual ou acima do limiar do canal (`min_tier`). A chave
   única (org, canal, scan) impede alertas repetidos.
2. Serviço próprio (`notifier`), com o papel da aplicação sob RLS, numa rede só sua
   (`alerts`) mais a rede core. Não tem a KEK, não fala com o broker nem com os workers.
   Cada entrega é tratada com a linha bloqueada (`FOR UPDATE SKIP LOCKED`): dois
   serviços nunca enviam o mesmo alerta. Falhas voltam a ser tentadas ao fim de 1, 5,
   30 e 120 minutos; à 5.ª fica `falhou`. Tudo fica na auditoria (`alerta.*`).
3. Controlo de SSRF, na API (ao criar) e outra vez no envio:
   - só `https`, só a porta 443, só nomes DNS (nada de IP literais), sem credenciais,
     sem fragmento, sem caracteres de controlo; nomes internos (`localhost`,
     `.internal`, `.local`, `.home.arpa`, nomes sem ponto) recusados;
   - o nome é resolvido uma vez e todos os endereços têm de ser públicos. Os endereços
     IPv6 que embrulham IPv4 (mapeados, 6to4, Teredo, NAT64) são desembrulhados antes
     de decidir;
   - a ligação vai para o IP validado, com o nome só no SNI e no `Host`: um DNS que muda
     de resposta entre a validação e a ligação (rebinding) não tem efeito;
   - sem redirecionamentos, sem proxy do ambiente, 5 s de limite por fase e no máximo 4 KB de
     resposta lidos.
4. O segredo HMAC de cada webhook é gerado pela API, mostrado uma vez e guardado selado
   (X25519 + HKDF-SHA256 + AES-256-GCM) para a chave pública do serviço de alertas, com
   o id do canal como contexto. A API só tem a chave pública: uma API comprometida não
   lê os segredos existentes. Um segredo copiado para outro canal não abre.
5. Assinatura: `X-Perimetro-Assinatura: t=<epoch>,v1=<hex>`, com
   `v1 = HMAC-SHA256(segredo, "<t>." + corpo)`. O recetor deve recusar `t` com mais de 5
   minutos para travar repetições.
6. Email por SMTP com STARTTLS obrigatório (validação do certificado) e texto simples.
   Os endereços são validados (sem CR/LF, sem `..`, sem domínios sem ponto) e o assunto
   perde os caracteres de controlo: não há injeção de cabeçalhos.
7. O conteúdo do alerta é mínimo: domínio, contagens e até 50 achados (regra, CVE,
   prioridade, nome:porta), mais o link para o painel. Nunca provas nem respostas
   recolhidas.
8. A auditoria da criação guarda só o nome do servidor do webhook: em muitos serviços
   (Slack, Teams) o caminho do URL é uma credencial.
9. No laboratório (`PERIMETRO_ALLOW_LAB=1`), a API aceita nomes `.lab.invalid` e o serviço
   de alertas só aceita os IP privados listados em `PERIMETRO_LAB_ALERT_NETWORKS`. Em
   produção estas variáveis não existem (teste de política do Compose).

## Riscos residuais
- A rede `alerts` tem saída para a Internet sem filtro por porta no anfitrião; o limite
  de porta 443 e de IP público está no código. Uma tabela nftables própria fica para o
  passo 2.7 (egress por serviço).
- O serviço de alertas confia nas CA públicas para TLS. Um certificado emitido
  indevidamente para o domínio do webhook permite intercetar o alerta (não o segredo:
  a assinatura não o revela).
- O email não tem DKIM próprio: depende do servidor SMTP configurado.
- O ponta a ponta do laboratório cobre o webhook; o email é testado com um SMTP falso
  (ordem STARTTLS, login, um único destinatário), sem servidor real.
