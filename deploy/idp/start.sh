#!/bin/bash
# Arranque do IdP incluído (ADR 0044). Lê a palavra-passe da BD de um Docker secret
# (nunca de variáveis no Compose) e importa o realm "perimetro" se o ficheiro gerado pelo
# instalador ainda existir. A importação não substitui um realm que já exista.
set -euo pipefail
rm -rf /opt/keycloak/data/import  # cópia de uma importação anterior
KC_DB_PASSWORD="$(cat /run/secrets/idp_db)"
export KC_DB_PASSWORD
args=(
  start
  --db=postgres --db-url-host=idp-db --db-url-database=keycloak --db-username=keycloak
  --hostname="https://${PERIMETRO_SITE}/idp" --http-relative-path=/idp
  --http-enabled=true --http-port=8080 --proxy-headers=xforwarded
  --http-management-relative-path=/
  --health-enabled=true --metrics-enabled=false
)
if [ -f /run/perimetro-idp/realm-perimetro.json ]; then
  mkdir -p /opt/keycloak/data/import
  cp /run/perimetro-idp/realm-perimetro.json /opt/keycloak/data/import/
  args+=(--import-realm)
fi
exec /opt/keycloak/bin/kc.sh "${args[@]}"
