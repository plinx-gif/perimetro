# Documentação

## Utilizar

- [Instalação rápida](instalacao-rapida.md): do servidor vazio ao primeiro relatório
- [Instalação manual](instalacao-manual.md), com um IdP próprio
- [Configurar o IdP](idp.md): Keycloak, Entra ID ou outro
- [Como funciona](como-funciona.md): o que é verificado em cada scan e porquê

## Operar

- [Operação](operacao.md): backups, reposição, rotação de chaves, KMS e verificação das imagens
- [Notas de cada versão](releases) e [resumo das alterações](../CHANGELOG.md)

## Segurança

- [Modelo de ameaças](threat-model.md): fronteiras, controlos e riscos que ficam
- [Matriz OWASP ASVS 5.0, nível 2](asvs-l2.md)
- [Pacote para pentest externo](pentest.md): âmbito, regras, contas e o que já foi testado
- [Reportar uma vulnerabilidade](../SECURITY.md)

## Desenvolver

- [Guia de contribuição](../CONTRIBUTING.md)
- [Decisões de arquitetura (ADR)](adr/README.md)
- [Laboratório](laboratorio.md): scans reais a alvos próprios
- [Domínio real e grátis](dominio-real.md): um comando faz o scan antes e depois a um domínio teu
- [Plano de fases](projeto/fases.md) e [revisão externa da v1.3](projeto/revisao-externa-v1.4.md)

### Pentesters autónomos no laboratório

Guias para correr agentes de ataque contra o laboratório, com modelo local e rede fechada
([ADR 0031](adr/0031-pentesters-autonomos-externos.md)):
[preparar a máquina](agentes/mint.md), [Shannon](agentes/shannon.md),
[ARTEX](agentes/artex.md) e [ARTEX no dia a dia](agentes/artex-dia-a-dia.md).
