#!/bin/bash
# Corre dentro do contentor do Keycloak, chamado por deploy/scripts/atualizar_idp.sh.
# Dá ao cliente "perimetro-gestao" o âmbito kc-admin-api, que a API de administração exige
# desde o Keycloak 26.8.2 (CVE-2026-19688). Só faz falta em realms criados antes da
# v1.5.1; os novos já o trazem (idp_realm.py). Pode correr mais do que uma vez.
#
# O realm "master" não tem administrador (ADR 0044): cria-se um cliente temporário, que é
# apagado à saída, mesmo que um passo falhe.
set -euo pipefail
K=/opt/keycloak/bin/kcadm.sh
CFG=$(mktemp)
TEMP="temp-ambito-$RANDOM$RANDOM"
TEMP_SECRET="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
KC_DB_PASSWORD="$(cat /run/secrets/idp_db)"
export TEMP_SECRET KC_DB_PASSWORD
UUID=""
limpar() {
  if [ -n "$UUID" ]; then
    "$K" delete "clients/$UUID" --config "$CFG" -r master ||
      echo "ATENÇÃO: apague à mão o cliente $TEMP do realm master" >&2
  fi
  rm -f "$CFG"
}
trap limpar EXIT

# As opções de arranque são as de start.sh: com outras, o Keycloak refazia a imagem do
# servidor que está a correr. Só a porta de gestão é outra, porque a 9000 está ocupada.
/opt/keycloak/bin/kc.sh bootstrap-admin service --client-id "$TEMP" \
  --client-secret:env=TEMP_SECRET \
  --db=postgres --db-url-host=idp-db --db-url-database=keycloak --db-username=keycloak \
  --http-relative-path=/idp --http-management-relative-path=/ \
  --health-enabled=true --metrics-enabled=false --http-management-port=9001
"$K" config credentials --config "$CFG" --server http://127.0.0.1:8080/idp --realm master \
  --client "$TEMP" --secret "$TEMP_SECRET"
id_de() { "$K" get "$1" --config "$CFG" -r "$2" -q "$3" --fields id --format csv --noquotes; }
UUID="$(id_de clients master "clientId=$TEMP")"
GESTAO="$(id_de clients perimetro clientId=perimetro-gestao)"
AMBITO="$("$K" get client-scopes --config "$CFG" -r perimetro --fields id,name --format csv --noquotes |
  grep ',kc-admin-api$' | cut -d, -f1)"
[ -n "$GESTAO" ] && [ -n "$AMBITO" ]
"$K" update "clients/$GESTAO/default-client-scopes/$AMBITO" --config "$CFG" -r perimetro
echo "âmbito kc-admin-api dado ao cliente perimetro-gestao"
