# ADR 0026: Auditoria de configuração no CI

- Estado: Aceite (15/12/2026).

## Contexto
Os testes provam o comportamento do código, mas não a configuração à volta dele: TLS
do Caddy, opções dos contentores, dependências com avisos novos e higiene do próprio
repositório. O passo 3.3 juntou quatro ferramentas abertas, todas com versão e
checksum (ou commit) fixos, a correr em cada push.

## Decisão
1. OSV-Scanner 2.7.1 aos lockfiles Python e do painel. É uma segunda fonte, independente
   do pip-audit e do npm audit. As exceções vêm do mesmo registo
   (`.security-exceptions.yaml`), com o mesmo prazo máximo de 90 dias.
2. testssl.sh 3.2.5 ao Caddy do laboratório, dentro do teste ponta a ponta: exige nota
   A+ e falha com qualquer achado LOW ou acima que não esteja em
   `deploy/lab/testssl/accepted.tsv`. Hoje só estão aceites dois achados próprios do
   certificado de laboratório (sem CRL/OCSP e sem CAA num domínio `.invalid`).
3. docker-bench-security 1.6.1 (CIS Docker Benchmark, secções 4 e 5) às imagens e aos
   contentores do Perímetro com a stack em pé. Cada aviso aceite tem justificação em
   `deploy/lab/docker-bench/accepted.tsv`; os restantes fazem falhar o CI. A secção do
   anfitrião (1 a 3) depende de cada servidor e fica no guia de operação.
4. OpenSSF Scorecard 5.7.0 em modo local, sobre os ficheiros do commit. Limiares em
   `tools/scorecard_gate.py`: 10 em Binary-Artifacts, Dangerous-Workflow,
   Dependency-Update-Tool, Pinned-Dependencies, SAST, Security-Policy,
   Token-Permissions e Vulnerabilities; 9 em License (o máximo sem a API).

O que a auditoria mudou no código:

- pip retirado das imagens app, egress e worker depois da instalação (o OSV mostrava o
  pip 24.0 das imagens Ubuntu com avisos; em execução ninguém precisa dele);
- teto de CPU e prioridade em todos os serviços (zona core 768, scanners 256): um
  scanner em ciclo já não disputa a CPU com a API e a base de dados;
- healthchecks na API, no BFF e no Caddy;
- ligação direta para o reporte privado de vulnerabilidades no SECURITY.md.

## O que fica de fora, e porquê
- Scorecard Fuzzing: só reconhece OSS-Fuzz, ClusterFuzzLite e Atheris. O projeto usa
  Hypothesis e Schemathesis (ADR 0024 e 0025).
- Scorecard Branch-Protection, Code-Review, Maintained, Signed-Releases: precisam da
  API e do histórico público. Ficam para quando o repositório for público.
- OSV às imagens: o resultado mistura pacotes do sistema sem correção publicada e
  falsos positivos (versões de Go embutidas nos binários). O bloqueio das imagens
  continua no Trivy (CVE críticas com correção), e o SBOM de cada versão está na Release.
