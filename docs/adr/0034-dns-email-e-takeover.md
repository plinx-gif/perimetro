# ADR 0034: DNS, email e subdomain takeover como achados do domínio

- Estado: Aceite (17/12/2026).

## Contexto
Até à v1.1.0 um achado pertencia sempre a um serviço (IP e porta). Mas uma parte grande
do risco de uma PME não está em portas abertas:

- sem SPF e DMARC, qualquer pessoa envia email em nome da empresa (fraude de fatura,
  falso CEO);
- um CNAME esquecido para um recurso Azure ou AWS apagado deixa outra pessoa criar o
  recurso com o mesmo nome e servir páginas no subdomínio da empresa;
- sem CAA, qualquer autoridade de certificação pode emitir certificados para o domínio.

São configurações que se leem no DNS público, sem tocar em nenhuma máquina do cliente.

## Decisão
1. O orquestrador faz as verificações (`perimetro/dnscheck/`) depois de planear e antes
   de despachar. Só corre com o TXT de verificação válido; se o plano ficar sem alvos
   (por exemplo, um único nome com CNAME pendente), o DNS ainda é verificado e o scan
   falha depois, como antes. Usa o mesmo resolver fixado do resto do plano.
2. Verificações e prioridades:

   | Regra | P | O que se vê |
   | --- | --- | --- |
   | `dns-subdominio-takeover` | P1 | CNAME para um serviço de nuvem que já não existe (Azure, Elastic Beanstalk) |
   | `dns-cname-dominio-livre` | P1 | CNAME para um domínio que não existe (pode ser registado) |
   | `dns-dmarc-em-falta` | P2 | sem `_dmarc` |
   | `dns-spf-permissivo`, `dns-spf-varios-registos` | P2 | `+all`/`?all`, ou dois SPF (erro permanente, RFC 7208) |
   | `dns-spf-em-falta`, `dns-spf-sem-all`, `dns-spf-demasiadas-consultas` | P3 | sem SPF, sem fecho, mais de 10 consultas |
   | `dns-dmarc-sem-protecao` | P3 | `p=none` |
   | `dns-cname-pendente` | P3 | CNAME para nome inexistente noutro serviço |
   | `dns-dmarc-parcial`, `dns-dmarc-sem-relatorios` | P4 | `pct<100`, sem `rua` |
   | `dns-dkim-nao-encontrado`, `dns-mta-sts-em-falta` | P4 | só com MX: seletores habituais sem chave, sem MTA-STS |
   | `dns-dnssec-inativo`, `dns-caa-em-falta` | P4 | sem DS, sem CAA |

   O takeover só é P1 onde o serviço aceita criar o nome por qualquer conta (lista curta
   e revista à mão em `TAKEOVER_SUFFIXES`). Nos outros casos é P3: o nome não serve nada
   hoje, mas fica à espera de quem o crie.
3. O DKIM é procurado em seletores conhecidos (Microsoft 365, Google, serviços de envio).
   Como pode existir com outro nome, o achado é P4 e diz que é preciso confirmar.
4. Os achados pertencem ao domínio: `findings.service_id` passa a opcional, com
   `domain_id` e `hostname` (migração 0012). Uma restrição garante que cada achado tem um
   serviço ou um domínio, nunca os dois. `source_tool = 'dns'`.
5. Ciclo de vida igual ao dos outros achados: novo, reaberto, corrigido, com eventos no
   scan que os viu (entram nas diferenças e nos alertas). Uma família de verificações só
   fecha achados quando foi conclusiva neste scan: um timeout no DNS nunca dá
   "corrigido". Risco aceite e falso positivo nunca são reabertos.
6. Respostas limitadas: no máximo 32 registos e 1024 caracteres por resposta, 25
   consultas a seguir `include` do SPF, 8 saltos de CNAME e 256 nomes por scan. Erros
   nas verificações ficam registados (sem valores do DNS) e não param o scan.

## Consequências
- O cliente vê no mesmo relatório o servidor desatualizado e o domínio que permite
  falsificar email, com a correção concreta de cada um.
- Relatórios, CSV, PDF e painel mostram "DNS" no lugar da porta nestes achados.
- O laboratório publica um SPF `+all` e um DMARC `p=none` em `example.com`; o E2E
  confirma os achados com o resolver real.
- Não testa se o servidor de email aceita relay nem envia emails: isso já seria
  interação ativa com o cliente, fora do âmbito de um EASM.
