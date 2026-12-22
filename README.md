<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/marca-escuro.svg">
  <img src="docs/imagens/marca-claro.svg" alt="" width="46">
</picture>

# Perímetro

**Descubra o que a sua empresa expõe na Internet e o que corrigir primeiro.**

[![CI](https://github.com/plinx-gif/perimetro/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/plinx-gif/perimetro/actions/workflows/ci.yml)
[![CodeQL](https://github.com/plinx-gif/perimetro/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/plinx-gif/perimetro/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/plinx-gif/perimetro?label=release&color=0e5a52)](https://github.com/plinx-gif/perimetro/releases/latest)
[![AGPL-3.0](https://img.shields.io/badge/licen%C3%A7a-AGPL--3.0-14171b)](LICENSE)

[English](README.en.md) · [Experimentar](#experimentar-em-dois-minutos) · [Instalar](#instalar) · [Documentação](docs/README.md) · [Contribuir](CONTRIBUTING.md)

O Perímetro é uma plataforma open-source de gestão da superfície de ataque externa (EASM),
auto-alojada e pensada para PME. Prova que o domínio é seu, encontra os serviços expostos,
procura vulnerabilidades e entrega uma lista curta, ordenada pelo que os atacantes já usam,
com a correção pronta a copiar.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/visao-geral-escuro.png">
  <img src="docs/imagens/visao-geral-claro.png" alt="Visão geral do Perímetro: leitura da exposição, fila de correção e mapa de EPSS por CVSS">
</picture>

<sub>Todas as imagens usam dados fictícios (exemplo.pt).</sub>

## Porquê o Perímetro

- **Ordena pelo risco real.** Primeiro o que está no catálogo KEV da CISA, depois a
  probabilidade de exploração (EPSS) e só no fim a gravidade (CVSS). Cada achado mostra que
  critério decidiu.
- **Diz como corrigir.** Configuração pronta para Caddy, nginx, Apache ou DNS e re-teste
  de um achado só. As receitas dos servidores web são validadas no CI com servidores reais.
- **Só analisa o que é seu.** Sem registo TXT confirmado não há scan, e nenhum scanner escolhe
  o próprio alvo.
- **Os dados ficam consigo.** Corre no seu servidor. As provas são cifradas com uma chave por
  organização, cada abertura no painel fica na auditoria e o login exige MFA.

## Experimentar em dois minutos

Ver o painel com dados fictícios só precisa de Node 22.12 ou superior. Não faz scans nem
precisa de base de dados.

```bash
git clone https://github.com/plinx-gif/perimetro && cd perimetro/web
npm ci && npm run demo
```

Abra <http://127.0.0.1:8787/?volume=normal>.

## Instalar

Num servidor Linux com Docker e um nome DNS a apontar para ele (4 vCPU e 8 GB chegam para uma
PME):

```bash
git clone https://github.com/plinx-gif/perimetro && cd perimetro
sudo deploy/scripts/instalar.sh --site perimetro.empresa.pt --email ti@empresa.pt
```

O instalador gera os segredos, arranca tudo com um Keycloak incluído e cria o primeiro
administrador. O painel abre num assistente que vai do domínio ao primeiro relatório.
Requisitos, tempos e limites do modo simples na [instalação rápida](docs/instalacao-rapida.md);
com um IdP próprio, siga a [instalação manual](docs/instalacao-manual.md).

> [!IMPORTANT]
> Use o Perímetro apenas em domínios seus ou com autorização escrita do titular.

## O que faz

| | |
| --- | --- |
| **Descobrir** | Nomes, IP (IPv4 e IPv6), portas e serviços; bases de dados, filas e acessos remotos abertos à Internet; origem acessível por trás de um CDN ou WAF |
| **Analisar** | CVE e configurações com nmap, httpx e nuclei; TLS e cabeçalhos; SPF, DMARC, DKIM, DNSSEC e subdomínios que podem ser tomados; chaves de API no JavaScript público; software em fim de vida; domínios parecidos |
| **Priorizar** | KEV, EPSS e CVSS, ajustados pela criticidade de cada ativo; reavaliação a cada 6 horas, sem scan novo |
| **Corrigir** | Receita por achado, prazo por prioridade, re-teste, aceitação de risco com justificação e data de fim |
| **Acompanhar** | Scans agendados, o que mudou em cada scan, alertas por email ou webhook assinado, resumo semanal e mensal |
| **Reportar** | Três PDF (executivo, técnico e superfície de ataque), CSV e ligação aos controlos da ISO 27001 e às medidas do NIS2 |

### Um achado explicado, não só uma nota

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/achado-escuro.png">
  <img src="docs/imagens/achado-claro.png" alt="Lista de achados com a análise de uma CVE ao lado: que critério decidiu a prioridade, prazos e correção">
</picture>

### Relatórios para quem decide e para quem corrige

![Capa e sumário do relatório executivo e fichas de correção do relatório técnico](docs/imagens/relatorios.png)

<details>
<summary>Leitura por ISO 27001 e NIS2</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/conformidade-escuro.png">
  <img src="docs/imagens/conformidade-claro.png" alt="Página de conformidade: controlos da ISO 27001 e medidas do NIS2 postos em causa">
</picture>

</details>

## Como funciona

```mermaid
flowchart LR
  D["Domínio com posse provada"] --> O["Orquestrador"]
  O -- "plano assinado" --> W["Workers isolados"]
  W --> P["Processador"]
  K["KEV e EPSS"] --> R["Prioridade"]
  P --> R
  R --> U["Painel, PDF e alertas"]
```

O orquestrador decide o que pode ser testado e assina um plano (Ed25519). Os workers correm sem
privilégios, só com a chave pública, e o nftables só os deixa chegar aos IP desse plano. O
processador valida os resultados antes de os guardar. O percurso completo está em
[Como funciona](docs/como-funciona.md).

## Segurança

O desenho parte do princípio de que alguma peça pode ser comprometida e limita o estrago:

- um worker comprometido não chega à base de dados, à API nem a IP fora do plano, o que é
  testado em cada push com contentores reais;
- isolamento entre organizações com Row Level Security forçada no PostgreSQL;
- login por OIDC com MFA obrigatória, sem tokens no browser, e CSP estrita com Trusted Types;
- imagens com SBOM e assinadas com cosign.

O CI ataca o próprio produto com fuzzing, sqlmap, nuclei, ZAP e tokens forjados. Nada disto o
torna imune: os riscos que ficam por resolver estão no [modelo de ameaças](docs/threat-model.md).
Para reportar uma vulnerabilidade, veja o [SECURITY.md](SECURITY.md).

## O que o Perímetro não é

- Não substitui um teste de intrusão feito por pessoas nem um scanner de rede interna.
- Não declara conformidade com a ISO 27001 ou o NIS2: mostra que controlos os achados põem em
  causa.
- Ainda não teve um pentest externo independente. O [pacote para o fazer](docs/pentest.md) está
  pronto.

## Contribuir

Python 3.12 ou superior, FastAPI e PostgreSQL no servidor; React e TypeScript no painel. O
[guia de contribuição](CONTRIBUTING.md) explica como montar o ambiente e correr os testes. O que
mudou em cada versão está no [CHANGELOG](CHANGELOG.md).

## Licença

[AGPL-3.0-only](LICENSE). Pode usar, alterar e alojar; quem disponibilizar uma versão alterada
como serviço tem de publicar o código dessa versão.
