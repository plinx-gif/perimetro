#!/bin/bash
# Corre dentro do contentor do Keycloak (ADR 0044), chamado por novo_utilizador.sh.
# Cria a conta com palavra-passe temporária e troca e OTP obrigatórios, e imprime o id
# (o "sub" dos tokens). Usa o cliente "perimetro-gestao" (só gere utilizadores) contra a
# API de administração local, que o Caddy não publica.
#   NOVO_EMAIL=... NOVO_TEMP=... /opt/perimetro/criar_utilizador.sh
set -euo pipefail
: "${NOVO_EMAIL:?}" "${NOVO_TEMP:?}"
K=/opt/keycloak/bin/kcadm.sh
CFG=$(mktemp)
trap 'rm -f "$CFG"' EXIT
"$K" config credentials --config "$CFG" --server http://127.0.0.1:8080/idp --realm perimetro \
  --client perimetro-gestao --secret "$(cat /run/perimetro-idp/gestao_secret.txt)" >/dev/null
ID=$("$K" create users --config "$CFG" -r perimetro -s "username=$NOVO_EMAIL" -s "email=$NOVO_EMAIL" \
  -s enabled=true -s emailVerified=true -s firstName=Utilizador -s lastName=Perimetro \
  -s 'requiredActions=["UPDATE_PASSWORD","CONFIGURE_TOTP"]' -i)
"$K" set-password --config "$CFG" -r perimetro --userid "$ID" --new-password "$NOVO_TEMP" --temporary >/dev/null
printf '%s' "$ID"
