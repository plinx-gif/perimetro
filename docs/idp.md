# Configuração do IdP (referência Keycloak)

Se não tem um IdP, o instalador rápido traz um Keycloak já configurado com estas regras
(e mais apertadas: OTP obrigatório para todos): ver [instalacao-rapida.md](instalacao-rapida.md).

O Perímetro delega a autenticação num IdP OIDC (ADR 0007 e 0013). Configuração mínima
num realm Keycloak; o Entra ID tem equivalentes diretos.

## Cliente do painel: `perimetro-painel`
- Client authentication: ligado (cliente confidencial). Copiar o segredo para
  `secrets/oidc_client_secret.txt` (substitui o valor gerado por `init_secrets.py`).
- Fluxos: só Standard flow. Desligar implicit, direct access grants e device flow.
- PKCE: `Proof Key for Code Exchange Code Challenge Method` = S256 (obrigatório).
- Valid redirect URIs: `https://<o-seu-domínio>/auth/callback` (exato, sem `*`).
- Valid post logout redirect URIs: `https://<o-seu-domínio>/`.
- Web origins: vazio (o browser nunca fala com o IdP por `fetch`).
- Mapper de audiência: acrescentar `perimetro-api` ao `aud` do token de acesso.

## Tokens e sessões
- Access token: 5 min. Refresh token: rotação ligada (Revoke refresh token = on,
  Refresh token max reuse = 0). Sessão SSO máxima: 8 h (igual à do BFF).
- Assinatura RS256 ou ES256.

## MFA obrigatória
- Fluxo de browser com OTP ou WebAuthn obrigatório para todos os utilizadores.
- O `amr` do token tem de incluir `mfa` (mapper "Authentication Method Reference" ou
  equivalente). A API e o BFF recusam tokens sem esse valor.

## Variáveis no Compose
`PERIMETRO_OIDC_ISSUER`, `PERIMETRO_OIDC_JWKS_URL`, `PERIMETRO_OIDC_CLIENT_ID`,
`PERIMETRO_PUBLIC_ORIGIN` (ex. `https://perimetro.empresa.pt`) e `PERIMETRO_SITE`
(ex. `perimetro.empresa.pt`).
