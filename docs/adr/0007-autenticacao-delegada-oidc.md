# ADR 0007: Autenticação delegada num IdP OIDC com MFA

- Estado: Aceite (14/12/2026)

## Contexto
Gestão própria de palavras-passe, sessões de login e MFA é uma das maiores fontes de
vulnerabilidades em aplicações web.

## Decisão
Authorization Code com PKCE contra um IdP OIDC (Keycloak incluído no Compose, ou Entra
ID). Validação de `state`, `nonce`, `iss`, `aud` e assinatura do ID token. MFA
obrigatório e deteção de força bruta no IdP. As contas nunca se ligam apenas pelo email.
A autorização (RBAC: administrador, analista, leitor) fica na API.

## Consequências
Mais um componente para operar (o IdP), em troca de não escrever código de autenticação.
