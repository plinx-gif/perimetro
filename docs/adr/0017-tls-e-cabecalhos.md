# ADR 0017: Verificações de TLS e cabeçalhos HTTP

- Estado: Aceite (15/12/2026).

## Contexto
Muitos problemas que uma PME tem na Internet não têm CVE: um certificado que expira na
próxima semana, um certificado autoassinado num portal de clientes, a falta de HSTS. O
httpx já faz o handshake TLS (`-tls-grab`), por isso não é preciso tráfego extra.

## Decisão
1. O httpx passa a incluir os cabeçalhos de resposta (`-irh`). O parser guarda só dois:
   `Strict-Transport-Security` e `Content-Security-Policy`, limpos e truncados. Cookies e
   o resto da resposta não são retidos.
2. Os dados TLS são validados como tudo o que vem de um worker: versão de uma lista
   fechada, data de validade válida, nomes limpos e limitados a 100. Dados malformados
   rejeitam o passo; uma sonda TLS falhada (`probe_status: false`) não gera achados.
3. `scanners/web_checks.py` decide, sem rede nem BD:

   | Regra | Quando | Prioridade |
   | --- | --- | --- |
   | `tls-certificado-expirado` | validade já passou | P2 |
   | `tls-certificado-a-expirar` | expira em 30 dias ou menos | P3 |
   | `tls-certificado-autoassinado` | autoassinado | P3 |
   | `tls-nome-nao-coincide` | o nome do plano não está no certificado (RFC 6125) | P3 |
   | `tls-versao-antiga` | negociou SSL 3.0, TLS 1.0 ou 1.1 | P3 |
   | `http-hsts-em-falta` | HTTPS sem HSTS ou com `max-age` abaixo de 180 dias | P4 |
   | `http-csp-em-falta` | página 2xx sem CSP | P4 |

   O nome do certificado é comparado com o nome do plano, não com o que o httpx diz,
   porque o httpx liga ao IP e marcaria sempre "não coincide".
4. Estes achados têm `source_tool = 'httpx'` e uma chave de deduplicação própria. Só um
   scan em que o httpx analisou o alvo os pode dar como corrigidos (ADR 0015).

## Riscos residuais
- A versão TLS é a negociada, a melhor que o servidor aceita. Um servidor com TLS 1.3 e
  ainda TLS 1.0 ativo não é detetado. Enumerar versões fica para uma verificação
  própria.
- Só a página inicial (`/`) é observada. Cabeçalhos diferentes noutras rotas não são
  vistos.

## Provas
- `tests/test_web_checks.py`: cada regra e os seus limites (datas, HSTS, códigos HTTP),
  RFC 6125 com casos de abuso, parser hostil (bidi, ANSI, tipos errados, cookies
  descartados). Cada condição tem um mutante que o teste apanha.
- `tests/test_scan_changes.py`: achados web vêm do httpx e só o httpx os corrige.
- `deploy/tests/api_e2e.py`: o httpx real contra o alvo do laboratório produz
  autoassinado, a expirar, HSTS e CSP em falta, e não "nome não coincide".
