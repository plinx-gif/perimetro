#!/usr/bin/env bash
# ZAP baseline (só regras passivas) contra o Caddy do laboratório, a partir da rede edge.
# Corre com a stack de laboratório já em pé (ver lab_api_e2e.sh). Falha com qualquer
# FAIL ou WARN que não esteja revisto em lab/zap/rules.tsv.
set -euo pipefail
cd "$(dirname "$0")/.."
COMPOSE=(docker compose -f compose.yaml -f lab/compose.lab.yaml --profile zap)
SITE=https://perimetro.lab.invalid

# O SPA não tem ligações para as rotas dinâmicas: cada uma é um alvo explícito.
TARGETS=(/ /scans /auth/session /auth/login /api/v1/me /api/v1/orgs)
rc=0
for path in "${TARGETS[@]}"; do
  echo "== ZAP baseline: $SITE$path"
  # -m 1: 1 min de spider; -T 5: teto de 5 min por alvo; -silent: sem descarregar
  # extras nem atualizações em execução (só as regras da imagem fixada).
  # -I não é usado: avisos falham.
  "${COMPOSE[@]}" run --rm --no-deps lab-zap \
    zap-baseline.py -t "$SITE$path" -c /zap/rules/rules.tsv -m 1 -T 5 -s -z "-silent" \
    || { echo "FALHA ZAP em $path"; rc=1; }
done
exit "$rc"
