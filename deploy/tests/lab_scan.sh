#!/usr/bin/env bash
# Scan real ao laboratório com a stack de produção da zona de scan (precisa de root).
# 1. tabela nftables de produção + exceção do lab (que ainda exige o plano);
# 2. broker, resolver (zona local do lab), três workers, egress e alvo do lab;
# 3. deploy/tests/lab_pipeline.py: planeamento real, egress, nmap/httpx/nuclei reais.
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

"${COMPOSE[@]}" up -d --no-build broker-scan resolver lab-target \
  worker-ports worker-web worker-vuln egress-controller
sleep 3
"${COMPOSE[@]}" ps

rc=0
python3 -I tests/lab_pipeline.py || rc=$?
nft list chain inet perimetro_scan forward | grep -E "perimetro-lab"
"${COMPOSE[@]}" logs --no-color egress-controller worker-ports worker-web worker-vuln lab-target | tail -30
exit "$rc"
