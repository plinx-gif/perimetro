# Alterações

Resumo por versão. As notas completas, com os passos de atualização, estão em
[docs/releases](docs/releases). O projeto segue o [SemVer](https://semver.org/spec/v2.0.0.html).

## [1.5.0](docs/releases/v1.5.0.md) (dezembro de 2026)

- Painel e relatórios redesenhados: visão geral com evolução e mapa de EPSS por CVSS, análise do
  achado ao lado da lista, página de conformidade, endereço próprio para cada página e achado
  (ADR 0051 e 0052).
- Prova técnica de cada achado no painel, aberta a pedido por analistas e administradores, com
  registo na auditoria e sem dar a chave das provas à API (ADR 0053).
- Relatório da superfície de ataque em PDF.
- `kev`, `epss` e `cvss` na lista de achados da API.
- README, documentação e guias de contribuição reorganizados; painel de demonstração com
  `npm run demo`.

## [1.4.0](docs/releases/v1.4.0.md) (18/12/2026)

- Instalação num comando, com Keycloak incluído, e assistente do primeiro scan.
- Criticidade e dono por ativo, aceitação de risco com data de fim, correções prontas a copiar.
- Expiração do domínio, software em fim de vida, serviços não-HTTP expostos e fila durável.

## [1.3.0](docs/releases/v1.3.0.md)

- Re-teste de um achado, prazos por prioridade e resumo mensal.
- Domínios parecidos e contas em fugas de dados, KEK num KMS, IPv6 e assinatura sem chave.

## [1.2.0](docs/releases/v1.2.0.md)

- KEV e EPSS em produção, DNS e email, segredos no código público, origem exposta.
- Ligação aos controlos da ISO 27001 e às medidas do NIS2.

## [1.1.0](docs/releases/v1.1.0.md)

- O produto passa a ser atacado em cada push; limite de pedidos no BFF e gVisor opcional.

## [1.0.0](docs/releases/v1.0.0.md)

- Primeira versão: posse do domínio, scans isolados, prioridade explicada, agendamento, alertas e
  relatórios.
