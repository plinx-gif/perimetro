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

cleanup() { "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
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

"${COMPOSE[@]}" logs --no-color api bff caddy lab-idp | tail -40
exit "$rc"
