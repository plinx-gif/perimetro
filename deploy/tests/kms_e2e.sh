#!/usr/bin/env bash
# KEK num OpenBao real, na stack completa, seguindo docs/operacao.md (ADR 0041). Corre com
# a stack do laboratório em pé e os dados do seed_lab.py (há DEK e provas cifradas).
#
# 1. OpenBao em modo servidor (TLS 1.3, selado): init, unseal, Transit, chave derivada,
#    política mínima e token periódico só com ela.
# 2. migrate-kms (KEK local -> KMS) e processador com compose.kms.yaml: um scan real é
#    gravado com a DEK do KMS; a chave derivada não abre a DEK com outra organização.
# 3. Ataques ao KMS: o token do Perímetro não exporta, não lê, não roda, não apaga a
#    chave nem cria tokens; nenhum outro contentor chega ao KMS; KMS selado ou token
#    revogado -> o processador não obtém a DEK (falha fechado) e recupera ao abrir.
# 4. Rotação: rotate no KMS + rewrap-kms -> todas as DEK na versão nova.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
BASE=(docker compose -f compose.yaml -f lab/compose.lab.yaml)
export PERIMETRO_KMS_ADDR=https://kms.lab.invalid:8200
KMS=("${BASE[@]}" -f compose.kms.yaml -f lab/compose.openbao.yaml)
rc=0
ok() { echo "ok    $*"; }
fail() { echo "FALHA $*"; rc=1; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else fail "$what"; fi; }
bao() {
  "${KMS[@]}" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/lab/tls/ca.crt \
    -e BAO_TLS_SERVER_NAME=kms.lab.invalid -e "BAO_TOKEN=${BAO_TOKEN:-}" lab-kms bao "$@"
}
psql_q() { "${BASE[@]}" exec -T postgres psql -U postgres -d perimetro -tAc "$1"; }
json() { python3 -I -c "import json,sys; print(json.load(sys.stdin)$1)"; }
ORG_A=$(python3 -I -c "import json; print(json.load(open('$ROOT/secrets/lab/ataques.json'))['org_id'])")
ORG_B=$(python3 -I -c "import json; print(json.load(open('$ROOT/secrets/lab/ataques.json'))['other_org_id'])")
# Sonda no processador em execução (rede, token e CA reais dele): embrulha uma DEK para a
# organização $1 e desembrulha-a com o contexto da organização $2.
PROBE='
import os, sys, uuid
from perimetro.core.vault import kek_from_env
kek = kek_from_env(os.environ)
try:
    blob = kek.wrap(os.urandom(32), uuid.UUID(sys.argv[1]))
    kek.unwrap(blob, uuid.UUID(sys.argv[2]))
    print("KMS_OK", blob[1:10].decode())
except Exception as exc:
    print("KMS_FALHA", type(exc).__name__)
    sys.exit(1)
'
probe() { "${KMS[@]}" exec -T processor python -I -c "$PROBE" "$1" "$2"; }

docker network inspect perimetro-kms >/dev/null 2>&1 || docker network create --internal perimetro-kms >/dev/null
"${KMS[@]}" up -d --no-deps lab-kms
for _ in $(seq 30); do bao status -format=json >/dev/null 2>&1 && break; [ $? -eq 2 ] && break; sleep 1; done

# 1. Inicialização como um operador faria (1 chave de unseal só no laboratório).
init=$(bao operator init -key-shares=1 -key-threshold=1 -format=json)
unseal=$(echo "$init" | json '["unseal_keys_b64"][0]')
BAO_TOKEN=$(echo "$init" | json '["root_token"]')
bao operator unseal "$unseal" >/dev/null
bao secrets enable transit >/dev/null
bao write -f transit/keys/perimetro type=aes256-gcm96 derived=true >/dev/null
"${KMS[@]}" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/lab/tls/ca.crt \
  -e BAO_TLS_SERVER_NAME=kms.lab.invalid -e "BAO_TOKEN=$BAO_TOKEN" lab-kms \
  bao policy write perimetro /etc/openbao/perimetro.hcl >/dev/null
app_token=$(bao token create -policy=perimetro -period=1h -orphan -no-default-policy -format=json | json '["auth"]["client_token"]')
install -m 0640 -g 10001 /dev/null "$ROOT/secrets/kms_token.txt"
printf '%s' "$app_token" > "$ROOT/secrets/kms_token.txt"
install -m 0644 "$ROOT/secrets/lab/tls/ca.crt" "$ROOT/secrets/kms_ca.pem"
ok "OpenBao em modo servidor: init, unseal, Transit, chave derivada, token com política mínima"

# 2. Migração da KEK local para o KMS (passo 4 de docs/operacao.md) e arranque com o overlay.
before=$(psql_q "SELECT count(*) FROM perimetro.tenant_keys WHERE get_byte(wrapped_dek, 0) = 1")
# Como em docs/operacao.md: a palavra-passe do perimetro_owner só neste contentor efémero.
OWNER=(-v "$ROOT/secrets/postgres_owner.txt:/run/secrets/postgres_owner:ro"
       -e PERIMETRO_DB_OWNER_PASSWORD_FILE=/run/secrets/postgres_owner)
"${KMS[@]}" run --rm --no-deps -T "${OWNER[@]}" -e PERIMETRO_KEK_PREVIOUS_FILE=/run/secrets/kek \
  -e PERIMETRO_KEK_PREVIOUS_ID=kek-1 --entrypoint python processor -I -m perimetro.db.cli migrate-kms \
  || fail "migrate-kms"
local_left=$(psql_q "SELECT count(*) FROM perimetro.tenant_keys WHERE get_byte(wrapped_dek, 0) = 1")
in_kms=$(psql_q "SELECT count(*) FROM perimetro.tenant_keys WHERE get_byte(wrapped_dek, 0) = 2 AND position('vault:v1:'::bytea in wrapped_dek) = 2")
check "migrate-kms: $before DEK locais passaram para o KMS ($in_kms em vault:v1, $local_left locais)" \
  test "$local_left" = 0 -a "$in_kms" -ge "$before" -a "$before" -gt 0
"${KMS[@]}" up -d --no-deps processor
sleep 3
if ! python3 -I tests/kms_scan.py; then
  fail "scan real com a KEK no KMS"
  "${KMS[@]}" logs --no-color --tail 30 orchestrator worker-vuln processor egress-controller || true
fi
check "processador embrulha e desembrulha DEK no KMS" probe "$ORG_A" "$ORG_A"
out=$(probe "$ORG_A" "$ORG_B" || true)
check "DEK da Lab A não abre com o contexto da Lab B (chave derivada): $out" grep -q KMS_FALHA <<<"$out"

# 3. Ataques com o token do Perímetro (o que um processador comprometido teria).
BAO_TOKEN_ROOT=$BAO_TOKEN
BAO_TOKEN=$app_token
for attempt in "read transit/keys/perimetro" "read transit/export/encryption-key/perimetro" \
               "write -f transit/keys/perimetro/rotate" "write transit/keys/perimetro/config deletion_allowed=true" \
               "delete transit/keys/perimetro" "token create -policy=root" "policy write tudo /etc/openbao/config.hcl" \
               "secrets disable transit" "write transit/encrypt/outra plaintext=YQ=="; do
  # shellcheck disable=SC2086
  if out=$(bao $attempt 2>&1); then fail "token do Perímetro conseguiu: $attempt"; else
    echo "$out" | grep -q "permission denied" && ok "token do Perímetro recusado: $attempt" \
      || fail "token do Perímetro: $attempt falhou sem 403 ($out)"
  fi
done
for svc in api bff orchestrator notifier worker-vuln; do
  # shellcheck disable=SC2016
  if "${KMS[@]}" exec -T "$svc" python -I -c 'import socket; socket.create_connection(("kms.lab.invalid", 8200), timeout=3)' >/dev/null 2>&1; then
    fail "$svc chega ao KMS"
  else
    ok "$svc não chega ao KMS (só o processador está na rede perimetro-kms)"
  fi
done

# KMS selado e token revogado: o processador falha fechado (erro, nada em claro).
BAO_TOKEN=$BAO_TOKEN_ROOT
bao operator seal >/dev/null
out=$(probe "$ORG_A" "$ORG_A" || true)
check "KMS selado: o processador não obtém DEK ($out)" grep -q "KMS_FALHA KmsUnavailableError" <<<"$out"
bao operator unseal "$unseal" >/dev/null
check "KMS de novo aberto: o processador volta a funcionar sem reiniciar" probe "$ORG_A" "$ORG_A"
bao token revoke "$app_token" >/dev/null
out=$(probe "$ORG_A" "$ORG_A" || true)
check "token revogado: o processador não obtém DEK ($out)" grep -q KMS_FALHA <<<"$out"

# 4. Rotação da chave no KMS e rewrap das DEK (token novo, como depois de uma revogação).
app_token=$(bao token create -policy=perimetro -period=1h -orphan -no-default-policy -format=json | json '["auth"]["client_token"]')
printf '%s' "$app_token" > "$ROOT/secrets/kms_token.txt"
bao write -f transit/keys/perimetro/rotate >/dev/null
"${KMS[@]}" run --rm --no-deps -T "${OWNER[@]}" --entrypoint python processor -I -m perimetro.db.cli rewrap-kms \
  || fail "rewrap-kms"
v2=$(psql_q "SELECT count(*) FROM perimetro.tenant_keys WHERE position('vault:v2:'::bytea in wrapped_dek) = 2")
total=$(psql_q "SELECT count(*) FROM perimetro.tenant_keys")
check "rotação: $v2 de $total DEK na versão 2 da chave do KMS" test "$v2" = "$total"
check "DEK na versão nova abrem no processador" probe "$ORG_A" "$ORG_A"

"${KMS[@]}" logs --no-color lab-kms | tail -5
exit "$rc"
