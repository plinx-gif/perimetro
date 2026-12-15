# ADR 0028: Limite de pedidos no BFF

- Estado: Aceite (15/12/2026).

## Contexto
O Caddy e o uvicorn limitam ligações em simultâneo (`limit_concurrency=200`), mas não
o ritmo. Um cliente sozinho podia repetir `/auth/login` sem fim (cada pedido cria um
pedido de autorização no IdP e um cookie de login), ou usar uma sessão roubada para
descarregar a API ao ritmo que a rede deixasse. A ADR 0014 e o modelo de ameaças (TB1)
deixavam isto como risco residual.

## Decisão
Token bucket em memória no BFF (`src/perimetro/bff/ratelimit.py`), com três âmbitos:

| Âmbito | Chave | Rotas | Omissão (por segundo : rajada) |
| --- | --- | --- | --- |
| `ip` | IP real do cliente | todas menos `/healthz` | 20 : 200 |
| `auth` | IP real do cliente | `/auth/login` e `/auth/callback` | 1 : 30 |
| `session` | SHA-256 do cookie de sessão | `/api/*` | 10 : 100 |

- O IP vem do Caddy, o único proxy de confiança (`PERIMETRO_TRUSTED_PROXY`). Um
  `X-Forwarded-For` enviado pelo cliente não muda a chave; o E2E prova-o com uma
  rajada que roda o cabeçalho a cada pedido.
- Acima do limite: `429 {"detail": "demasiados pedidos"}` com `Retry-After` em
  segundos inteiros. A recusa acontece antes de qualquer rota, por isso não cria
  cookies nem pedidos ao IdP.
- Registo de segurança `limite de pedidos atingido` com o IP e o âmbito, no máximo uma
  linha por chave e por minuto, para o registo não servir de amplificador.
- Memória limitada a 50 000 chaves por âmbito, com descarte da menos recente. Rodar
  IPs só faz chaves antigas recomeçar cheias; a memória não cresce.
- Relógio monotónico: um relógio que anda para trás não cria pedidos.
- Configurável por `PERIMETRO_BFF_LIMITS` (ex.: `ip=20:200,auth=1:30,session=10:100`).
  Valores fora do formato ou dos tetos fazem o BFF recusar arrancar.

Os valores por omissão pensam numa PME atrás de um único IP público (NAT): 30 logins
seguidos e 20 pedidos por segundo para o escritório inteiro chegam para o painel; um
script que tente mais é travado.

## Consequências
- O estado é de um processo. Com N réplicas do BFF o limite efetivo é N vezes maior;
  quem escalar horizontalmente deve pôr o limite num ponto partilhado (balanceador ou
  Redis). Documentado em `docs/operacao.md`.
- Não substitui proteção volumétrica: um ataque distribuído satura a ligação antes de
  chegar ao BFF. Isso é trabalho do fornecedor de rede ou de um CDN.
- A API não tem limite próprio porque só é acessível pelo BFF (rede `core`); se um dia
  for exposta diretamente, precisa do mesmo mecanismo.
- No laboratório os limites de `ip` e `session` sobem (o ffuf e o ZAP fazem milhares de
  pedidos) e o de `auth` desce para 1 : 20, para o E2E ver o 429.

## Testes
- `tests/test_ratelimit.py`: ritmo, rajada, `Retry-After` arredondado para cima,
  chaves independentes, descarte LRU, relógio a recuar, registo uma vez por minuto,
  configuração inválida e hash do cookie.
- `tests/test_bff.py`: 429 em `/auth/login` e `/auth/callback` com o mesmo balde, limite
  por sessão na API, `X-Forwarded-For` ignorado e `/healthz` fora do limite. Confirmado
  que os testes falham com o limitador desligado.
- `deploy/tests/bff_e2e.py`: rajada de 40 pedidos pelo Caddy, com 429, `Retry-After` e
  o painel estático a continuar a responder.
