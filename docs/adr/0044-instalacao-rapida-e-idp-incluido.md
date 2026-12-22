# ADR 0044: Instalação rápida, IdP incluído e assistente do primeiro scan

- Estado: Aceite (17/12/2026).

## Contexto
Uma revisão externa (docs/projeto/revisao-externa-v1.4.md) apontou o risco principal do
Perímetro para uma PME: se a primeira instalação demorar mais de 30 minutos até haver um
relatório útil, toda a engenharia de segurança passa a ser um custo. Na v1.3.0 a
instalação tinha passos manuais e, sobretudo, exigia um IdP OIDC com MFA já configurado
(Keycloak ou Entra), que uma PME típica não tem.

A KEK já ficava num ficheiro por omissão; o KMS (ADR 0041) é opcional. Não era aí que se
perdia tempo.

## Decisão
1. `deploy/scripts/instalar.sh`: um comando, cinco passos com o tempo de cada um
   (anfitrião, rede e segredos, identidade, imagens e arranque, organização). Valida os
   argumentos antes de mexer no anfitrião, pode ser corrido outra vez e não reescreve
   segredos.
2. IdP incluído por omissão (`deploy/compose.idp.yaml`): Keycloak 26.8.3 (26.4.7 até à v1.5.0) e uma BD
   PostgreSQL própria (rede interna `idp`), fixados por digest. O Keycloak fica em
   `https://<site>/idp/`, atrás do mesmo Caddy e com o mesmo certificado ACME: um só
   registo DNS. A API e o BFF chegam ao emissor pelo Caddy, que tem o nome do site como
   alias na rede edge (não depende de hairpin NAT no router).
3. O realm é gerado pelo instalador (`deploy/scripts/idp_realm.py`) com as regras de
   docs/idp.md, mais apertadas: palavra-passe e OTP REQUIRED para todos (não
   CONDITIONAL), registo de contas e reset fechados, proteção contra força bruta,
   política de 12 caracteres, PKCE S256, redirect exato, `amr` com `mfa`. O primeiro
   utilizador tem palavra-passe temporária, mostrada uma vez, e tem de a mudar e
   configurar o OTP no primeiro login. Não há administrador no realm master e a consola
   de administração não é publicada (404 no Caddy). O ficheiro do realm, que tem a
   palavra-passe temporária, é apagado depois da importação.
4. O Keycloak não arranca com a raiz só de leitura (reconstrói a configuração no
   arranque). Compensação: sem capacidades, sem novos privilégios, utilizador sem root,
   segredos só de leitura, BD numa rede interna só dele.
5. OTP configurado durante o login: o Keycloak não o conta como fator usado nesse login
   (o `amr` sai sem `mfa`), e a API recusa o token. O BFF distingue este caso
   (`MfaMissingError`), manda o painel para `/?erro=mfa`, e o botão "Entrar" passa a
   pedir `prompt=login` (OIDC Core 3.1.2.1), o que obriga a palavra-passe e OTP. Nunca se
   aceita um token sem `mfa`.
6. Assistente do primeiro scan no painel (separador "Início", aberto por omissão enquanto
   não houver um scan concluído): domínio, registo TXT com verificação automática de 15
   em 15 segundos (no máximo 10 minutos), scan ao domínio e ao www por omissão, espera, e
   ligação ao relatório executivo. Não há API nova: o passo deduz-se dos domínios e dos
   scans.
7. IdP externo continua suportado (`--idp-externo --issuer ... --admin-sub ...`).

## Tempos medidos
No runner do GitHub (2 vCPU, sem cache), a construção de todas as imagens demora cerca
de 5 minutos e um scan real ao laboratório cerca de 2 minutos; o Keycloak fica pronto em
menos de 1 minuto. Do servidor vazio ao login ficam cerca de 10 minutos. O que falta até
ao relatório depende sobretudo da propagação do TXT no fornecedor de DNS (1 a 15
minutos) e do tamanho do scan.

## Provas
- `tests/test_instalacao.py`: regras do realm (OTP obrigatório, PKCE, redirect exato,
  sem registo), segredos escritos uma vez e com permissões apertadas, argumentos do
  instalador validados antes de tocar no anfitrião.
- `tests/test_compose_policy.py`: endurecimento e isolamento do overlay do IdP; consola de
  administração não publicada.
- `deploy/tests/idp_incluido.sh` (CI, job "IdP incluído"): Keycloak real com o realm
  gerado; emissor público; PKCE e redirect exato exigidos; login completo com troca de
  palavra-passe e configuração do OTP; token sem `mfa` nesse primeiro login; no login
  seguinte OTP errado recusado e token com `mfa`, audiência `perimetro-api` e emissor
  certo; reinício sem o ficheiro do realm mantém o realm.
- Testes do BFF (`?erro=mfa` sem sessão, `prompt=login` só com `?novamente=1`) e do
  painel (passos do assistente, valores do DNS mostrados como texto).

## Consequências
- Uma PME sem IdP instala com um comando e entra com MFA desde o primeiro dia.
- O Keycloak acrescenta cerca de 1 GB de memória ao anfitrião. Quem já tem um IdP usa
  `--idp-externo` e não paga isso.
- A KEK continua num ficheiro no modo simples: quem copiar o disco leva a KEK e a BD. A
  passagem para um KMS (ADR 0041) faz-se depois, sem reescrever provas.
