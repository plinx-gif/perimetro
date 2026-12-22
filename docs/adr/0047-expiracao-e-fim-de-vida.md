# ADR 0047: Expiração do domínio e do certificado, software em fim de vida

- Estado: Aceite (17/12/2026).

## Contexto
A revisão externa (docs/projeto/revisao-externa-v1.4.md) apontou três prazos que uma PME perde
de vista e que o Perímetro não seguia: o registo do domínio (se expira, o site e o email
param e o nome pode ser registado por outra pessoa), o certificado TLS (já havia aviso a
30 dias, sempre P3) e software que deixou de ter correções de segurança.

## Decisão
1. Domínio, por RDAP (RFC 9082/9083/9224), no serviço intel, uma vez por dia:
   - o servidor de cada TLD vem do bootstrap da IANA (`data.iana.org/rdap/dns.json`),
     só `https`, pelo sufixo mais comprido (`com.pt` antes de `pt`);
   - um TLD sem RDAP no bootstrap fica sem verificação (log, sem achado). Nem todos os
     ccTLD publicam RDAP; confirme no bootstrap se o do seu domínio está lá;
   - regra `dominio-a-expirar`, achado de domínio: P1 na última semana ou já expirado,
     P2 até 30 dias, P3 até 60. Renovado, o achado fecha; a aproximar-se outra vez,
     reabre. O pedido segue as regras dos feeds (ADR 0033): IP público fixado, sem
     redirecionamentos, teto de bytes;
   - a lista dos domínios vem de `hibp_domains()` (só ids e nomes dos verificados). O
     intel ganha `UPDATE (status)` em `findings` para fechar e reabrir (migração 0020).
2. Certificado: o aviso a 30 dias passa a P2 na última semana (`EXPIRY_URGENT`); até lá
   continua P3.
3. Fim de vida, com o catálogo do endoflife.date no código (`intel/data/eol.json`):
   - gerado por `deploy/scripts/eol_catalogo.py` a partir de um commit fixo do repositório
     endoflife-date/endoflife.date; um teste regenera-o e exige o mesmo ficheiro;
   - sem consultas em produção: funciona sem Internet e o resultado de um scan não depende
     de um serviço externo. O catálogo é revisto em cada versão;
   - 13 produtos (nginx, Apache httpd, Tomcat, PHP, MySQL, MariaDB, PostgreSQL, WordPress,
     Drupal, Joomla, Node.js, OpenSSL, jQuery), detetados no texto do serviço do nmap e
     do httpx (banner, X-Powered-By, tecnologias);
   - regra `software-fim-de-vida`, confiança "potencial": P2 se o fim foi há mais de um
     ano (ou não tem data), P3 se é recente. A justificação diz para confirmar no
     servidor, porque Debian, Ubuntu e RHEL corrigem falhas sem mudar a versão.
4. As três regras têm correção pronta (ADR 0046), frase no relatório executivo e
   mapeamento ISO 27001/NIS2 (A.5.30 e art. 21.º, n.º 2, alínea c) para o domínio).

## Consequências
- O laboratório anuncia `nginx/1.18.0`: o E2E passa a esperar o achado de fim de vida
  (P2) e o certificado de 2 dias passa a P2.
- Falsos positivos possíveis com versões de distribuição (backports); por isso não há P1
  por fim de vida.
- Testes: tests/test_rdap.py (bootstrap, parser, prioridades e o ciclo abrir, subir,
  fechar e reabrir com BD real), tests/test_eol.py (deteção, ciclos, catálogo fixo),
  tests/test_processor.py e tests/test_web_checks.py.
