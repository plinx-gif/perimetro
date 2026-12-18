#!/usr/bin/env bash
# Acrescenta uma pessoa à organização, com o IdP incluído (ADR 0044).
#
#   sudo deploy/scripts/novo_utilizador.sh ana@empresa.pt analyst
#
# Cria a conta no Keycloak (palavra-passe temporária, troca e OTP obrigatórios no 1.º
# login) e dá-lhe o papel na organização criada pelo instalador. Fala com a API de
# administração do Keycloak de dentro do contentor (não é publicada pelo Caddy), com o
# cliente "perimetro-gestao", que só gere utilizadores.
set -euo pipefail
EMAIL="$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')"
PAPEL="${2:-}"
[[ "$EMAIL" =~ ^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}$ ]] || { echo "uso: $0 EMAIL viewer|analyst|admin" >&2; exit 2; }
case "$PAPEL" in viewer|analyst|admin) ;; *) echo "papel: viewer, analyst ou admin" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "corra com sudo (lê os segredos)" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ORG_ID="$(cat "$ROOT/secrets/idp/org_id.txt")"
# shellcheck disable=SC1091
SITE="$(. "$ROOT/deploy/.env" && printf '%s' "$PERIMETRO_SITE")"
TEMP="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
cd "$ROOT/deploy"

SUB=$(docker compose exec -T -e NOVO_EMAIL="$EMAIL" -e NOVO_TEMP="$TEMP" idp \
  /opt/perimetro/criar_utilizador.sh)
[[ "$SUB" =~ ^[0-9a-f-]{36}$ ]] || { echo "o Keycloak não criou a conta" >&2; exit 1; }
docker compose run --rm --no-deps -T --entrypoint python processor -I -m perimetro.db.cli \
  add-member "$ORG_ID" "https://$SITE/idp/realms/perimetro" "$SUB" "$PAPEL"
echo "Conta criada: $EMAIL ($PAPEL)"
echo "Palavra-passe temporária (envie por um canal à parte): $TEMP"
echo "No 1.º login: nova palavra-passe e uma app de autenticação (OTP)."
