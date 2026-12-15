# ADR 0013: BFF do painel e sessões no servidor

- Estado: Aceite (15/12/2026).

## Contexto
O painel React precisa de chamar a API em nome do utilizador. Guardar tokens OIDC no
browser (localStorage, sessionStorage ou memória do JavaScript) expõe-nos a qualquer
XSS e a extensões. O padrão recomendado para aplicações de browser com backend
próprio é o BFF (IETF draft "OAuth 2.0 for Browser-Based Applications", secção BFF).

## Decisão
1. **BFF** (`perimetro.bff`, serviço próprio): faz o login OIDC com authorization
   code + PKCE S256 como cliente confidencial (`client_secret_basic`), valida o ID
   token (assinatura, `iss`, `aud` = `client_id`, `exp`, `nonce`, `azp`, MFA no `amr`)
   e guarda os tokens no servidor. O browser só recebe um cookie opaco.
2. **Cookies**:
   - `__Host-perimetro_sessao`: 256 bits aleatórios, `HttpOnly`, `Secure`,
     `SameSite=Strict`, `Path=/`, sem `Domain`, `Max-Age` de 8 h.
   - `__Host-perimetro_login` (10 min): `state`, `nonce` e `code_verifier` cifrados
     com AES-256-GCM. `SameSite=Lax` porque o regresso do IdP é uma navegação de
     outro site; é apagado no callback, com sucesso ou não.
3. **Sessões no PostgreSQL**, esquema `perimetro_bff`, papel `perimetro_bff` sem
   USAGE no esquema `perimetro` (dados dos tenants) e o papel da aplicação sem USAGE
   no `perimetro_bff`. A BD guarda o SHA-256 do identificador e o payload cifrado
   (AES-256-GCM, AAD = `id_hash`); as chaves derivam por HKDF de um segredo de 32
   bytes lido de ficheiro. Expiração absoluta de 8 h (também na restrição da tabela) e
   de 30 min por inatividade. Um login novo apaga a sessão anterior (fixação).
4. **Renovação de tokens** com `SELECT ... FOR UPDATE`: pedidos paralelos esperam
   pelo primeiro e voltam a verificar a validade, por isso o refresh token (de uso
   único no Keycloak) só é usado uma vez. Falha na renovação termina a sessão.
5. **CSRF em camadas**: `SameSite=Strict`; `Sec-Fetch-Site` tem de ser `same-origin`
   (ou ausente); em POST, PUT, PATCH e DELETE, `Origin` igual à origem pública e
   cabeçalho `X-Perimetro-Csrf: 1`. O BFF não responde a preflights CORS.
6. **Proxy estreito**: só `/api/v1/...` com segmentos `[A-Za-z0-9._~-]` (sem `.` no
   início, logo sem `..`), até 8 segmentos, corpo até 64 KiB, query até 2 KiB. Para a
   API seguem só `Authorization`, `Accept`, `Content-Type` e `X-Forwarded-For`; da API
   voltam só `Content-Type` e `Content-Disposition`. Sem redirecionamentos.
7. **`/v1/me`** na API: lista as organizações do utilizador através da função
   `perimetro.my_organizations()` (SECURITY DEFINER, só as linhas de `app.user_id`).

## Rotação do identificador de sessão
O ASVS 5.0 (V7.2.4) exige um identificador novo em cada autenticação, o que o BFF faz.
Não há rotação periódica durante a sessão: com pedidos paralelos do painel, criaria
falsos logouts ou janelas em que dois identificadores são válidos. O tempo de vida
curto (30 min sem atividade, 8 h no máximo) limita o valor de um cookie roubado.

## Riscos residuais
- Quem compromete o BFF tem os tokens de acesso das sessões ativas (é inerente ao
  padrão). O BFF não tem acesso aos dados dos tenants na BD.
- O segredo do cliente OIDC e a chave das sessões estão em ficheiros no anfitrião
  (Docker secrets). Sem HSM no MVP.
- O logout local apaga a sessão; o logout no IdP depende de o browser seguir o
  `end_session_endpoint` devolvido.
