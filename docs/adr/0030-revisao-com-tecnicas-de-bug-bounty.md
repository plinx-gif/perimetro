# ADR 0030: Revisão com técnicas de bug bounty (Claude-BugHunter)

- Estado: Aceite (15/12/2026).

## Contexto
As fases 3.1 a 3.6 usaram ferramentas automáticas. Faltava percorrer o Perímetro com a
lista de técnicas que um caçador de bug bounty aplica à mão: corridas, fixação de sessão,
reutilização do código OAuth, CORS, cabeçalhos de host e redirecionamentos.

## Decisão
- Usar o [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (MIT)
  como lista de verificação, no commit `5d1c9f3` (08/12/2026, mais de 7 dias antes da
  adoção). As skills foram lidas como texto de referência e não foram instaladas no
  agente: são instruções de terceiros. A revisão não encontrou caracteres invisíveis
  nem instruções escondidas. As frases do tipo "ignore previous instructions" que lá
  aparecem são exemplos de ataques a LLM, não injeção.
- Não usar o servidor MCP do HackerOne nem dar tokens.
- Skills aplicadas: `hunt-race-condition`, `hunt-session`, `hunt-oauth`, `hunt-cors`,
  `hunt-host-header`, `hunt-open-redirect` e `hunt-business-logic`. As de IDOR, SQLi,
  SSRF, CSRF e XSS já estavam cobertas (ADR 0018, 0024 e 0027).

## Achado
Condição de corrida no limite de 20 scans por dia por organização. A API e o agendador
contavam os scans das últimas 24 h e só depois inseriam o novo, em READ COMMITTED e sem
bloqueio. Com vários domínios verificados (a regra de um scan ativo por domínio só trava
o mesmo domínio), pedidos simultâneos viam todos 19 e passavam. Com 8 pedidos em
paralelo foram aceites 2 ou 3 em vez de 1.

Impacto: baixo. Uma organização com MFA podia exceder o próprio limite anti-abuso em
poucos scans. O egress continua a impedir mais de um scan ativo por IP em 24 h.

Correção: a API e o agendador tomam o mesmo `pg_advisory_xact_lock` por organização
(`core/limits.py`) antes de contar. Os canais de alerta já faziam isto.

## Testes acrescentados
- `tests/test_api.py::test_daily_scan_limit_holds_under_concurrency`: 8 pedidos em
  paralelo com 19 scans feitos dão exatamente um 202. Falhava antes da correção.
- `tests/test_schedules.py::test_scheduler_waits_for_the_scan_quota_lock`: o agendador
  espera pelo bloqueio que uma API a meio de um pedido segura. Falhava antes da correção.
- `deploy/tests/bff_e2e.py`, no laboratório real:
  - fixação: um id de sessão plantado pelo atacante nunca autentica e o login emite um
    novo;
  - o cookie copiado antes do logout deixa de servir;
  - o callback OAuth da vítima aberto noutro browser não dá sessão;
  - o mesmo código de autorização não serve duas vezes, mesmo com o cookie de login
    reposto;
  - uma `Origin` alheia não recebe `Access-Control-*`, também no preflight;
  - `next`, `return_to`, `redirect_uri` e `X-Forwarded-Host` do cliente não mudam o
    redirecionamento do login.

## Sem achado
- Sessões: o id vem sempre de `os.urandom(32)`, é guardado como hash, e o logout
  apaga-o no servidor.
- O cooldown de 24 h por IP no egress usa `SET NX EX` do Redis (atómico) e o egress
  trata uma mensagem de cada vez.
- A unicidade de domínios, agendas, scans ativos e alertas está garantida na BD.
