# ADR 0036: WAF e CDN detetados, e origem do site acessível sem eles

- Estado: Aceite (17/12/2026).

## Contexto
Muitas PME põem o site atrás de um CDN ou WAF (Cloudflare, Sucuri, Imperva, Akamai,
CloudFront, Azure Front Door, Fastly). A proteção só vale se a origem não estiver
acessível diretamente: quem descobrir o IP da origem contorna o WAF, o limite de
pedidos e a proteção contra DDoS. É uma das falhas mais comuns nestas configurações, e
o IP costuma estar à vista num subdomínio esquecido (`origem.`, `direct.`, `cpanel.`,
`ftp.`) que aponta diretamente para o servidor.

O Perímetro não é um CDN nem um WAF e não vai ser (ver o roadmap dos níveis 2 e 3): o
que acrescenta é dizer ao cliente se a proteção que paga pode ser contornada.

## Decisão
1. O httpx passa a correr com `-cdn` (listas de IP de CDN/WAF embutidas no binário,
   sem consultas externas) e `-hash mmh3` (impressão do corpo da resposta).
2. Um serviço está protegido quando o httpx o classifica como `cdn` ou `waf`, ou quando
   a resposta traz um cabeçalho que só esse fornecedor envia (`cf-ray`,
   `x-sucuri-id`, `x-iinfo`, `x-amz-cf-id`, `x-azure-ref`, `akamai-grn`, entre outros).
   Nuvem genérica (`cloud`) não conta como proteção.
3. Origem exposta (`origem-exposta`, P2, confiança potencial): no mesmo scan, um nome
   está protegido e outro nome do domínio, num IP diferente e sem proteção, serve o
   mesmo site: mesma impressão do corpo, ou o mesmo título desde que não seja genérico
   ("Welcome to nginx!", "403 Forbidden", "Login", ...). O achado fica no serviço da
   origem e explica como fechar: aceitar só os IP do CDN (firewall) ou usar o túnel do
   fornecedor, retirar o registo DNS e mudar o IP se já foi público.
4. Nenhum pedido novo: só se comparam respostas que o httpx já obteve para alvos do
   plano. Não se manda o `Host` do site protegido para outros IP, porque isso seria
   pedir a um IP um nome que o plano não lhe atribui.
5. O parser aceita só `cdn_type` em `cdn|waf|cloud` e impressões numéricas; o resto da
   resposta continua sem ser guardado.

## Consequências
- Não descobre origens que não estejam no DNS do domínio (histórico de DNS, cabeçalhos
  de email, certificados antigos). Seriam fontes passivas de terceiros: ficam para o
  nível 3, com cuidado com o âmbito.
- Páginas dinâmicas mudam o corpo de pedido para pedido. Aí só o título apanha a
  origem; com título genérico, perde-se (falso negativo, nunca falso positivo).
- Um scan que só inclua o nome da origem, sem o nome protegido, não vê a relação e
  fecha o achado. A correção só se confirma com os dois nomes no scan.
- Detetar a falta de WAF num site não é um achado: para uma PME pode não fazer
  sentido, e encheria o relatório de avisos sem ação clara.
