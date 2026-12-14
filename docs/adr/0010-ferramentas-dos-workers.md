# ADR 0010: Ferramentas dos workers: proveniência fixada e naabu fora do MVP

- Estado: Aceite (14/12/2026). Altera a ADR 0004 (lista de ferramentas).

## Contexto
A fase 1d substitui os runners simulados por binários reais. Cada binário é código de
terceiros que corre perto de dados hostis (respostas de servidores na Internet), por
isso a origem de cada um tem de ser verificável e reprodutível.

## Decisão
1. **Imagem própria dos workers** (`deploy/docker/worker.Dockerfile`), separada da
   imagem da API: os workers recebem ferramentas de scan; a API e o orquestrador não.
2. **Proveniência fixada:**
   - httpx v1.12.0 e nuclei v3.11.0 copiados das imagens oficiais da ProjectDiscovery,
     fixadas por digest SHA-256 (o digest cobre o binário; uma tag reescrita não muda a
     build).
   - Templates nuclei da tag v10.5.3; a build falha se o commit não for
     `06e2a782a9a17331248f1d5b970e155b825213df`. O `.git` é removido e o nuclei corre
     com `-disable-update-check`: não há atualizações de templates em produção.
   - nmap do arquivo Ubuntu noble (imagem base fixada por digest).
   - O httpx oficial é um binário musl dinâmico; instala-se o pacote `musl`.
3. **naabu fora do MVP.** O `nmap -sT -sV --top-ports` já faz a descoberta de portas
   em modo connect, sem `NET_RAW`. Uma ferramenta a menos é menos superfície, menos uma
   dependência a atualizar e um passo a menos por alvo. O papel `ports` executa só o
   nmap; o planeador não emite naabu e um teste garante as duas coisas. O valor
   `Tool.NAABU` mantém-se no manifesto para que planos antigos falhem de forma explícita
   (nenhum papel o aceita) em vez de falharem na validação.
4. **Execução:** binários num diretório fixo (`/opt/perimetro/bin`), `PATH` e `HOME`
   apontados para um diretório temporário por comando, rootfs read-only, utilizador
   10001, sem capabilities, bits setuid/setgid removidos na build e versões verificadas
   na própria build.

## Consequências
- A imagem tem cerca de 710 MB, dos quais 86 MB são templates. Aceitável no MVP.
- Atualizar uma ferramenta é uma alteração de digest revista e com CI (Dependabot para
  as imagens; templates atualizados à mão com novo commit fixado e validação no lab).
- O Trivy analisa também esta imagem; vulnerabilidades CRITICAL com correção bloqueiam.
- Risco residual: um binário oficial comprometido na origem antes de ser publicado. A
  mitigação é a contenção (sem BD, egress por plano, sem capabilities), não a confiança.
