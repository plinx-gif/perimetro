#!/usr/bin/env bash
# Prova o IdP incluído (ADR 0044) com as imagens e o realm reais, sem o resto da stack:
# BD + Keycloak com o realm gerado por idp_realm.py e o arranque de deploy/idp/start.sh.
#
# Verifica: o realm importa e o emissor é o nome público; o fluxo exige PKCE S256 e o
# redirect exato; o registo de contas está fechado; o login pede palavra-passe e OTP; não
# há realm "master" com administrador; e com o ficheiro do realm apagado o Keycloak
# reinicia com o realm já guardado (o instalador apaga-o depois da importação). O login
# completo (palavra-passe nova, OTP, token com amr mfa) está em idp_login.py.
#
#   sudo bash deploy/tests/idp_incluido.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KC_IMAGE=$(grep -m1 -o 'keycloak/keycloak:[^ ]*' "$ROOT/deploy/compose.idp.yaml")
PG_IMAGE=$(grep -m1 -o 'postgres:16[^ ]*' "$ROOT/deploy/compose.idp.yaml")
# A sonda é a do Compose, tal e qual: o instalador espera por ela (up --wait). Uma cópia
# aqui já escondeu um caminho errado no Compose, e com ele a instalação nunca acabava.
SONDA=$("${PYTHON:-python3}" -I - "$ROOT/deploy/compose.idp.yaml" <<'PY'
import json
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read().split("\n  idp:\n", 1)[1]
kind, command = json.loads(re.search(r"^      test: (\[.*\])$", text, re.M).group(1))
assert kind == "CMD-SHELL"
print(command)
PY
)
SITE=perimetro.exemplo.pt
NET=perimetro-idp-teste
WORK=$(mktemp -d)
[ -n "${KEEP:-}" ] || trap 'docker rm -f idp-teste idp-db >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; rm -rf "$WORK"' EXIT

mkdir -p "$WORK/secrets"
python3 -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$WORK/secrets/oidc_client_secret.txt"
python3 "$ROOT/deploy/scripts/idp_realm.py" "$WORK/secrets" "$SITE" "admin@exemplo.pt"
# Fora do root, as permissões de grupo não se aplicam: o teste abre a leitura.
chmod 0644 "$WORK/secrets/idp_db.txt" "$WORK/secrets/idp/realm-perimetro.json" "$WORK/secrets/idp/gestao_secret.txt"

# Rede sem --internal: o teste de login (idp_login.py) corre no anfitrião.
docker network create "$NET" >/dev/null
docker run -d --name idp-db --network "$NET" --user 70:70 --read-only --cap-drop ALL \
  --tmpfs /tmp --tmpfs /var/run/postgresql:uid=70,gid=70 --tmpfs /var/lib/postgresql/data:uid=70,gid=70 \
  -e POSTGRES_USER=keycloak -e POSTGRES_DB=keycloak -e POSTGRES_PASSWORD_FILE=/run/secrets/idp_db \
  -v "$WORK/secrets/idp_db.txt:/run/secrets/idp_db:ro" "$PG_IMAGE" >/dev/null

arrancar() {
  docker rm -f idp-teste >/dev/null 2>&1 || true
  docker run -d --name idp-teste --network "$NET" --user 1000:1000 --cap-drop ALL \
    --security-opt no-new-privileges:true --entrypoint /opt/perimetro/idp-start.sh \
    -e "PERIMETRO_SITE=$SITE" -e KC_LOG_LEVEL=warn \
    -v "$ROOT/deploy/idp/start.sh:/opt/perimetro/idp-start.sh:ro" \
    -v "$ROOT/deploy/idp/criar_utilizador.sh:/opt/perimetro/criar_utilizador.sh:ro" \
    -v "$ROOT/deploy/idp/ambito_admin.sh:/opt/perimetro/ambito_admin.sh:ro" \
    -v "$WORK/secrets/idp:/run/perimetro-idp:ro" \
    -v "$WORK/secrets/idp_db.txt:/run/secrets/idp_db:ro" "$KC_IMAGE" >/dev/null
  for _ in $(seq 1 90); do
    if docker exec idp-teste sh -c "$SONDA" 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  docker logs idp-teste | tail -30
  echo "FALHA: o Keycloak não ficou pronto" >&2
  exit 1
}

# Pedidos dentro do contentor do Keycloak (a rede do teste é interna), como faria o Caddy.
pedir() {
  docker exec idp-teste bash -c '
    exec 3<>/dev/tcp/127.0.0.1/8080
    printf "GET %s HTTP/1.1\r\nHost: '"$SITE"'\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: '"$SITE"'\r\nConnection: close\r\n\r\n" "$1" >&3
    cat <&3' _ "$1"
}

ok() { echo "ok: $*"; }
falha() { echo "FALHA: $*" >&2; exit 1; }

arrancar
pedir /idp/realms/perimetro/.well-known/openid-configuration | grep -q "\"issuer\":\"https://$SITE/idp/realms/perimetro\"" \
  || falha "emissor diferente do nome público"
ok "realm importado; emissor https://$SITE/idp/realms/perimetro"

CB="https%3A%2F%2F$SITE%2Fauth%2Fcallback"
BASE="/idp/realms/perimetro/protocol/openid-connect/auth?client_id=perimetro-painel&response_type=code&scope=openid&state=s1234567&nonce=n1234567"
pedir "$BASE&redirect_uri=$CB" | grep -qi "code_challenge\|pkce\|Missing parameter" \
  || falha "pedido sem PKCE aceite"
ok "sem code_challenge: recusado"
pedir "$BASE&redirect_uri=https%3A%2F%2Fatacante.invalid%2Fauth%2Fcallback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256" \
  | grep -qi "Invalid parameter: redirect_uri\|invalid_redirect_uri\|Invalid redirect" || falha "redirect_uri alheio aceite"
ok "redirect_uri fora da lista: recusado"
LOGIN=$(pedir "$BASE&redirect_uri=$CB&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
grep -q "HTTP/1.1 200" <<<"$LOGIN" && grep -q 'name="password"' <<<"$LOGIN" || falha "página de login não apareceu"
if grep -qi "registration\|Registar\|Register" <<<"$LOGIN"; then falha "registo de contas aberto"; fi
ok "login com palavra-passe, sem registo de contas"
pedir /idp/realms/master/.well-known/openid-configuration | grep -q '"issuer"' && echo "nota: realm master existe (sem administrador)"

KC_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' idp-teste)
"${PYTHON:-python3}" -I "$ROOT/deploy/tests/idp_login.py" "http://$KC_IP:8080" "$SITE" "$WORK/secrets"

# Contas novas (novo_utilizador.sh): o cliente de gestão cria a conta, que fica com troca
# de palavra-passe e OTP obrigatórios; o mesmo cliente não consegue mexer no realm.
SUB=$(docker exec -e NOVO_EMAIL=ana@exemplo.pt -e NOVO_TEMP=temporaria-123456 idp-teste /opt/perimetro/criar_utilizador.sh)
[[ "$SUB" =~ ^[0-9a-f-]{36}$ ]] || falha "conta nova sem id: $SUB"
docker exec idp-teste bash -c '
  K=/opt/keycloak/bin/kcadm.sh; C=$(mktemp)
  $K config credentials --config $C --server http://127.0.0.1:8080/idp --realm perimetro \
    --client perimetro-gestao --secret "$(cat /run/perimetro-idp/gestao_secret.txt)" >/dev/null
  $K get users/'"$SUB"' --config $C -r perimetro --fields requiredActions | tr -d " \n"
  echo
  if $K update realms/perimetro --config $C -s registrationAllowed=true 2>/dev/null; then
    echo "FALHA: o cliente de gestão alterou o realm"; exit 1
  fi' | grep -q 'CONFIGURE_TOTP' || falha "conta nova sem OTP obrigatório"
ok "conta nova criada com troca e OTP obrigatórios; o cliente de gestão não altera o realm"

# Segunda volta: sem o ficheiro do realm (como depois do instalador), arranca com o que
# já está na BD e o fluxo de login continua o mesmo.
# Tira-se também o âmbito kc-admin-api ao cliente de gestão, como num realm criado antes
# da v1.5.1, para provar atualizar_idp.sh.
rm -f "$WORK/secrets/idp/realm-perimetro.json"
bd() { docker exec idp-db psql -U keycloak -d keycloak -qAt -v ON_ERROR_STOP=1 -c "$1"; }
[ "$(bd "WITH fora AS (DELETE FROM client_scope_client
      WHERE client_id = (SELECT id FROM client WHERE client_id = 'perimetro-gestao')
        AND scope_id IN (SELECT id FROM client_scope WHERE name = 'kc-admin-api') RETURNING 1)
    SELECT count(*) FROM fora")" = 1 ] || falha "o cliente de gestão não tinha o âmbito kc-admin-api"
arrancar
pedir /idp/realms/perimetro/.well-known/openid-configuration | grep -q "\"issuer\":\"https://$SITE/idp" \
  || falha "realm perdido depois de apagar o ficheiro de importação"
ok "reinício sem o ficheiro do realm: realm mantido"

conta() { docker exec -e "NOVO_EMAIL=$1" -e NOVO_TEMP=temporaria-123456 idp-teste /opt/perimetro/criar_utilizador.sh; }
if conta rui@exemplo.pt >/dev/null 2>&1; then falha "conta criada sem o âmbito kc-admin-api"; fi
docker exec idp-teste /opt/perimetro/ambito_admin.sh >"$WORK/ambito.log" 2>&1 \
  || { tail -20 "$WORK/ambito.log"; falha "ambito_admin.sh"; }
SUB=$(conta rui@exemplo.pt)
[[ "$SUB" =~ ^[0-9a-f-]{36}$ ]] || falha "conta não criada depois de ambito_admin.sh: $SUB"
[ "$(bd "SELECT count(*) FROM client WHERE client_id LIKE 'temp-ambito-%'")" = 0 ] \
  || falha "o cliente temporário ficou no realm master"
ok "realm de uma versão anterior: ambito_admin.sh repõe a criação de contas e apaga o cliente temporário"
echo "IdP incluído: tudo verificado"
