#!/bin/bash
# Arranque do Keycloak do laboratório: lê os segredos de ficheiros (nunca de variáveis no
# Compose) e importa o realm "lab" com eles. Só no laboratório (compose.keycloak.yaml).
set -euo pipefail
PERIMETRO_LAB_CLIENT_SECRET="$(cat /run/secrets/oidc_client_secret)"
PERIMETRO_LAB_USER_PASSWORD="$(cat /etc/lab/keycloak/password)"
PERIMETRO_LAB_OTP_SECRET="$(cat /etc/lab/keycloak/otp)"
export PERIMETRO_LAB_CLIENT_SECRET PERIMETRO_LAB_USER_PASSWORD PERIMETRO_LAB_OTP_SECRET
exec /opt/keycloak/bin/kc.sh start-dev --import-realm \
  --hostname=https://idp.lab.invalid --http-enabled=false --https-port=443 \
  --https-certificate-file=/etc/lab/tls/idp.crt \
  --https-certificate-key-file=/etc/lab/tls/idp.key \
  --health-enabled=true --http-management-scheme=http
