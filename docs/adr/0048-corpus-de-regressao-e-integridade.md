# ADR 0048: Corpus de regressão das deteções, catálogo de RLS e templates nuclei por hash

- Estado: Aceite (17/12/2026).

## Contexto
A revisão externa (docs/projeto/revisao-externa-v1.4.md) apontou três riscos de regressão
silenciosa: uma alteração a um parser ou a uma regra que mude o que o cliente vê sem
nenhum teste dar por isso; uma tabela nova sem RLS (os testes de dois tenants cobriam as
tabelas conhecidas, não as futuras); e templates do nuclei fixados só pelo commit Git
(SHA-1).

## Decisão
1. Corpus em `tests/corpus/`:
   - `servicos/<caso>/`: saídas das ferramentas para um alvo (nmap XML, httpx, nuclei e
     jsscan em JSONL) e `esperado.json` com os achados (regra, CVE, prioridade, confiança,
     estado). O teste corre-as pelo processador real, com BD, como um scan;
   - `dns/<caso>.json`: respostas DNS de um domínio e `<caso>.esperado.json` com as
     regras e prioridades;
   - casos iniciais: site bem configurado (nenhum achado), o alvo do laboratório,
     WordPress antigo (Apache 2.2, PHP 5.6, TLS 1.0, certificado expirado), CVE no KEV,
     DNS bem configurado, PME típica, takeover e SPF com `+all`;
   - uma mudança intencional regenera os esperados com `PERIMETRO_CORPUS_ATUALIZAR=1` e
     o diff entra no mesmo commit, para revisão. Corre no job de testes do CI.
2. `tests/test_rls_catalog.py` lê o catálogo do PostgreSQL depois de todas as migrações:
   todas as tabelas do esquema `perimetro` com RLS forçada; as tabelas sem `org_id` são
   uma lista fechada com o motivo; cada tabela com `org_id` tem política para os
   serviços e todas as políticas que abrangem app, intel, bff ou PUBLIC filtram por
   `current_org()`; e uma organização inexistente não vê nenhuma linha de nenhuma
   tabela. As políticas só do dono ficam de fora: só são alcançáveis pelas funções
   SECURITY DEFINER das migrações, testadas uma a uma.
3. Templates do nuclei: além da tag e do commit, a build verifica o SHA-256 do conteúdo
   (lista ordenada de `sha256sum` de todos os ficheiros, sem `.git` e `.github`). Uma tag
   reescrita, uma colisão SHA-1 ou um espelho adulterado param a build. Atualizar os
   templates passa a exigir os três valores no Dockerfile.

## Consequências
- O corpus documenta, com exemplos, o que o Perímetro reporta para alvos típicos; é
  também material para a apresentação do projeto.
- Os casos com datas usam datas longe do presente (certificados em 2099, fins de vida
  com mais de um ano) para não mudarem com o tempo.
