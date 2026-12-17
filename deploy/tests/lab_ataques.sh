#!/usr/bin/env bash
# Ataques autenticados ao laboratório com ferramentas open-source reais, na stack completa
# (core + zona de scan + laboratório). Complementa o lab_api_e2e.sh e corre num job à
# parte do CI. Cada fase falha o job sozinha; a matriz das 18 áreas está em docs/pentest.md.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
COMPOSE=(docker compose -f compose.yaml -f lab/compose.lab.yaml)

bash scripts/host_prereqs.sh
python3 scripts/init_secrets.py "$ROOT/secrets" >/dev/null
python3 -I tests/lab_support.py prepare
nft delete table inet perimetro_scan 2>/dev/null || true
nft -f nftables/scan-egress.nft
bash lab/lab-nft.sh

cleanup() {
  PERIMETRO_KMS_ADDR=https://kms.lab.invalid:8200 "${COMPOSE[@]}" -f compose.kms.yaml \
    -f lab/compose.openbao.yaml down -v --remove-orphans >/dev/null 2>&1 || true
  docker network rm perimetro-kms >/dev/null 2>&1 || true
}
[ -n "${KEEP_STACK:-}" ] || trap cleanup EXIT  # KEEP_STACK=1: depuração local

"${COMPOSE[@]}" up -d --no-build
sleep 5

rc=0
phase() { echo; echo "=== $1"; }

phase "preparação (organizações, domínio verificado, 1 scan real)"
python3 -I tests/seed_lab.py || { "${COMPOSE[@]}" logs --no-color | tail -80; exit 1; }

phase "1. ZAP ativo ao painel com sessão OIDC (Caddy + BFF)"
python3 -I tests/zap_painel.py || rc=1

phase "2. Schemathesis contra a API viva (autenticado, entre organizações, sem MFA)"
python3 -m pytest -p no:cacheprovider -q tests/schemathesis_live.py || rc=1

phase "3. Playwright: XSS armazenado e fluxos de sessão num browser real"
"${COMPOSE[@]}" --profile browser run --rm --no-deps lab-browser /opt/tests/browser_e2e.py || rc=1

phase "4. OIDC contra um Keycloak real (redirect_uri, state, PKCE, MFA, força bruta)"
KC=("${COMPOSE[@]}" -f lab/compose.keycloak.yaml)
"${KC[@]}" up -d --no-build
for _ in $(seq 90); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$("${KC[@]}" ps -q lab-idp)")" = healthy ] && break
  sleep 2
done
python3 -I - <<'PY' || rc=1
import sys
sys.path.insert(0, "tests")
from api_e2e import create_org
print("organização do Keycloak:", create_org("Lab Keycloak", "4e998b40-cc10-46b2-a1be-6ba59c8f18ed"))
PY
"${KC[@]}" --profile e2e run --rm --no-deps lab-client /opt/tests/keycloak_e2e.py || rc=1
"${KC[@]}" logs --no-color lab-idp | tail -20
# Volta ao IdP simulado (as fases seguintes usam tokens do JWKS do laboratório).
"${COMPOSE[@]}" up -d --no-build
for _ in $(seq 60); do curl -sf http://127.0.0.1:8000/healthz >/dev/null && break; sleep 1; done

phase "6. DNS rebinding de ponta a ponta (servidor DNS atacante real)"
python3 -I tests/rebinding_e2e.py || rc=1
"${COMPOSE[@]}" logs --no-color --no-log-prefix lab-rebind | tail -15
# O caso 3 congela os workers com docker pause; um worker pode ficar preso no BLPOP
# depois do unpause e o scan seguinte nunca fecha. Reiniciar deixa-os limpos.
"${COMPOSE[@]}" restart worker-ports worker-web worker-vuln >/dev/null

phase "7. Fugas de credenciais com o simulador da API do HIBP"
bash tests/hibp_e2e.sh || rc=1

# Por último: a KEK passa para o KMS e não volta ao ficheiro nesta corrida.
phase "5. KEK num OpenBao real (modo servidor, TLS), na stack completa"
bash tests/kms_e2e.sh || rc=1

"${COMPOSE[@]}" logs --no-color api bff caddy lab-idp | tail -40
exit "$rc"
