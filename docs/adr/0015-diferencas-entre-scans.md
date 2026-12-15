# ADR 0015: Diferenças entre scans

- Estado: Aceite (15/12/2026).

## Contexto
Um cliente quer saber o que mudou desde o último scan: o que apareceu, o que já
corrigiu e o que voltou. O erro mais caro aqui é dizer "corrigido" quando o alvo
simplesmente não respondeu, porque o cliente deixa de olhar para um problema que
continua lá.

## Decisão
1. O processador regista, por scan, que alvos cada ferramenta analisou mesmo (correu e
   saiu com 0) em `scan_coverage`, e em que scans cada achado foi visto em
   `finding_observations`.
2. Um achado passa a `corrigido` só quando, ao mesmo tempo:
   - o scan terminou sem nenhum passo falhado (`done`);
   - a ferramenta que o produziu (`findings.source_tool`) analisou aquele alvo
     (hostname e IP) neste scan;
   - o achado não foi visto neste scan;
   - o estado era `aberto` ou `reaberto`. Decisões de pessoas (`risco_aceite`,
     `falso_positivo`) nunca são alteradas.
3. Um achado `corrigido` que volta a aparecer passa a `reaberto`.
4. Cada mudança fica em `finding_events` (novo, corrigido, reaberto), só de acréscimo
   para a aplicação e com RLS forçada. A API expõe-na em
   `GET /v1/orgs/{org}/scans/{scan}/changes` (papel viewer) e o painel mostra-a por scan.
   Os alertas (passo 2.4) vão ler a mesma tabela.

## Consequências e riscos residuais
- Um worker comprometido pode esconder achados (devolver saída vazia com código 0) e
  com isso marcá-los como corrigidos. Isto já era verdade antes: o worker é a fonte dos
  resultados. A mitigação é o isolamento do worker (ADR 0009) e a reavaliação no scan
  seguinte, que os reabre.
- Se o conjunto de templates do nuclei mudar entre scans, um achado cujo template saiu
  aparece como corrigido. As atualizações de templates passam por revisão (ADR 0010).
- A chave de deduplicação inclui o IP. Se um nome mudar de IP, os achados do IP antigo
  ficam abertos até um scan analisar esse IP. É conservador (nunca esconde nada), mas
  pode deixar achados antigos por fechar à mão.

## Provas
- `tests/test_scan_changes.py`: três scans seguidos, alvo que não respondeu, passo
  falhado, falha noutra ferramenta, ferramenta errada, outro alvo, decisões humanas e
  isolamento entre organizações. Cada condição do ponto 2 tem um mutante que o teste
  apanha.
- `deploy/tests/api_e2e.py`: scan real, o alvo do laboratório deixa de expor o `/.git/`
  e o scan seguinte mostra `git-config` como corrigido.
