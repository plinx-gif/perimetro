#!/usr/bin/env bash
# Stack completa (core + zona de scan + laboratório) e teste ponta a ponta pela API.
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
trap cleanup EXIT

"${COMPOSE[@]}" up -d --no-build
sleep 5
"${COMPOSE[@]}" ps -a

rc=0
python3 -I tests/api_e2e.py || rc=$?
"${COMPOSE[@]}" logs --no-color db-init api orchestrator processor egress-controller | tail -40
exit "$rc"
