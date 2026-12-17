# syntax=docker/dockerfile:1.7
# Painel (React, build Vite) servido pelo Caddy. Bases fixadas por digest.

FROM node:22.24.0-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
WORKDIR /web
COPY web/package.json web/package-lock.json web/.npmrc ./
# proxy_ca (opcional): CA de um proxy TLS corporativo, só durante a instalação.
# --ignore-scripts: nenhum pacote corre código na instalação.
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    npm ci --ignore-scripts --no-audit --no-fund
COPY web/index.html web/vite.config.ts web/tsconfig.json ./
COPY web/src ./src
RUN npm run build \
    && ! grep -l '<script>' dist/index.html \
    && test -z "$(find dist -name '*.map')"

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
# A imagem oficial dá cap_net_bind_service ao binário; aqui as capacidades são todas
# retiradas (cap_drop ALL) e a porta 443 é aberta por sysctl no Compose. A cópia
# descarta o atributo de capacidades do ficheiro; os bits setuid/setgid são removidos.
RUN cp /usr/bin/caddy /usr/bin/caddy.novo \
    && mv /usr/bin/caddy.novo /usr/bin/caddy \
    && chmod 0755 /usr/bin/caddy \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && mkdir -p /etc/caddy/tls.d /etc/caddy/idp.d \
    && addgroup -g 10004 -S caddy-perimetro \
    && adduser -u 10004 -S -G caddy-perimetro -H -s /sbin/nologin caddy-perimetro
COPY deploy/caddy/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /web/dist /srv/painel
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER 10004:10004
