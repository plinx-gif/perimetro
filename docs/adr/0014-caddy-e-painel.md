# ADR 0014: Caddy à frente do painel e do BFF

- Estado: Aceite (15/12/2026).

## Decisão
1. **Só o Caddy é publicado** (80 e 443). Serve os ficheiros estáticos do painel e
   encaminha `/api/*` e `/auth/*` para o BFF. A API não é acessível a partir da
   Internet: só o BFF fala com ela, pela rede `core`.
2. **TLS automático (ACME)** em produção. No laboratório, o Caddy recebe um certificado
   de uma CA de teste gerada no momento (`lab_support.py prepare`, válida 2 dias).
3. **Cabeçalhos**: HSTS de 2 anos, `X-Content-Type-Options`, `Referrer-Policy
   no-referrer`, `Permissions-Policy`, COOP e CORP `same-origin`, `X-Frame-Options
   DENY`, sem `Server`. CSP do painel: `default-src 'none'`, `script-src 'self'`,
   `style-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`,
   `base-uri 'none'`, `form-action 'self'`, `require-trusted-types-for 'script'`,
   `trusted-types 'none'`. O build do Vite não tem scripts inline nem source maps.
4. **Compressão só nos ficheiros estáticos**: as respostas do BFF não são comprimidas
   (BREACH).
5. **Cadeia de IP do cliente**: o Caddy substitui o `X-Forwarded-For` recebido; o BFF
   só confia no IP do Caddy e a API só no IP do BFF (IPs fixos no Compose). O teste
   ponta a ponta envia um `X-Forwarded-For` forjado e confirma na auditoria o IP real.
6. **Contentor**: utilizador 10004, rootfs só de leitura, sem capacidades (a imagem
   oficial dá `cap_net_bind_service` ao binário; a cópia remove-a e as portas abrem
   por `sysctl net.ipv4.ip_unprivileged_port_start`), API de administração desligada
   (`admin off`), limites de tempo e de corpo (128 KB).

## Riscos residuais
- Sem limite de pedidos por IP no Caddy base (exige um módulo externo). O BFF limita a
  concorrência e a API limita scans por dia; um WAF ou rate limit à frente fica para
  depois do MVP.
- O Caddy guarda as chaves ACME no volume `caddy-data` (proteção do anfitrião).
