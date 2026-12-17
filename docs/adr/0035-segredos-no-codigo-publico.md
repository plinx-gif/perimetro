# ADR 0035: segredos e source maps no código público do site (jsscan)

- Estado: Aceite (17/12/2026).

## Contexto
Chaves de API esquecidas no JavaScript de um site são uma das fugas mais comuns e mais
rápidas de explorar: há robôs que leem bundles à procura de `sk_live_`, `AKIA` ou
`ghp_` e usam as chaves em minutos. Os source maps publicados por engano entregam o
código-fonte original, com comentários, rotas internas e, às vezes, as mesmas chaves.

Até aqui, o Perímetro só via o que o nuclei encontrava na página inicial. Os scripts
que a página carrega nunca eram lidos.

## Decisão
1. Ferramenta nova, `jsscan`, no worker de vulnerabilidades (papel `vuln`, mesmo IP e
   mesmas regras de egress que o nuclei). Só corre em alvos ACTIVE e entra no plano
   assinado como qualquer outra ferramenta. É código do Perímetro em Python, sem
   dependências novas, lançado pelo runner com argv fixo, ambiente vazio, timeout de
   5 minutos e teto de 1 MB de saída.
2. O que pede, sempre ligado ao IP do plano com o nome no Host e no SNI (sem DNS):
   - a página inicial (HTTPS 443, senão HTTP 80), com até 3 redirecionamentos para o
     mesmo nome e porta;
   - os `<script src>` do mesmo nome, porta e esquema. Scripts de CDN ou de outros
     domínios não estão no plano: não se pedem (e o nftables recusava-os);
   - os source maps: comentário `sourceMappingURL`, cabeçalhos `SourceMap` e
     `X-SourceMap`, e `<script>.map` quando o comentário foi retirado.
   Tetos: 40 pedidos, 3 MB por resposta, 30 MB no total, 10 s por pedido, 0,2 s entre
   pedidos. Só GET, sem cookies nem parâmetros novos.
3. Catálogo curto (`scanners/secrets.py`) de formatos com prefixo ou estrutura própria:
   chaves privadas PEM, Stripe `sk_live`/`rk_live`, GitHub, GitLab, npm, Slack, SendGrid,
   OpenAI, Anthropic, Azure Storage (P1); AWS `AKIA`/`ASIA`, webhook do Slack, Twilio,
   Mailgun, Telegram (P2); chave de API da Google (P4, porque as chaves de browser são
   públicas por natureza e o risco está nas restrições). Valores de documentação e
   marcadores (`EXAMPLE`, `xxxx`, pouca variedade) são ignorados. Nada de deteção por
   entropia: dá demasiados falsos positivos.
4. O segredo nunca sai do worker. A saída leva só a regra, o caminho, uma impressão
   SHA-256 de 16 hex (para reconhecer a mesma chave de um scan para o outro) e uma
   amostra com o prefixo público, os dois últimos caracteres e o comprimento. O
   processador volta a validar tudo (regra do catálogo, impressão hex, caminho
   relativo, amostra limpa e cortada a 64 caracteres).
5. Nunca se testa uma chave no fornecedor: seria usar a credencial de outra pessoa.
   O achado diz isso e pede para confirmar e revogar.
6. Achados: `segredo-<tipo>` (um por chave e serviço) e `source-map-exposto` (P3 com
   código-fonte incluído, P4 sem). `source_tool = 'jsscan'`; ficam corrigidos quando o
   jsscan volta a correr nesse alvo e já não os vê (como as outras ferramentas).
7. Buckets públicos (S3, Azure Blob, GCS) ficam de fora: são infraestrutura partilhada
   de terceiros, fora do âmbito verificado por TXT, e o Perímetro não faz scans a
   infraestrutura partilhada (revisão red team de 14/12). Fica para uma verificação
   passiva própria, se fizer sentido.

## Consequências
- Um scan tem mais um passo (4 em vez de 3) e cerca de 40 pedidos a mais por alvo.
- O lab serve um `app.js` com uma chave falsa montada em memória e o respetivo source
  map; o E2E e o teste do pipeline confirmam os dois achados e que o valor não sai do
  worker.
- Sites que montam os scripts só por JavaScript (sem `<script src>` no HTML) ficam
  parcialmente cobertos. Correr um browser no worker abria uma superfície de ataque
  muito maior (ADR 0006); não compensa.
