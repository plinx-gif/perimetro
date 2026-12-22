#!/usr/bin/env bash
# Scan real a um domínio teu, com o DNS no deSEC, do início ao fim (docs/dominio-real.md). Precisa de root.
#
#   sudo bash deploy/lab/tudo.sh DOMINIO           # antes, correção, depois e PDF
#   sudo bash deploy/lab/tudo.sh DOMINIO limpar    # repõe os registos como estavam
#
# Constrói as imagens e arranca o laboratório se ainda não estiver de pé. O token do deSEC
# é pedido no terminal, sem eco, e só existe na memória do processo.
set -euo pipefail
cd "$(dirname "$0")/../.."

DOMINIO="${1:-}"
ACAO="${2:-tudo}"
if [ -z "$DOMINIO" ] || { [ "$ACAO" != tudo ] && [ "$ACAO" != limpar ]; }; then
  sed -n '2,8p' "$0" >&2
  exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "Corre com sudo." >&2; exit 1; }

if [ ! -x .venv/bin/python3 ]; then
  echo "A criar o ambiente Python (.venv)..."
  python3 -m venv .venv
  .venv/bin/pip install -q --require-hashes -r requirements/dev.lock
  [ -n "${SUDO_UID:-}" ] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" .venv
fi
export PATH="$PWD/.venv/bin:$PATH"

if [ "$ACAO" = tudo ]; then
  if ! curl -sf -o /dev/null http://127.0.0.1:8000/healthz || [ ! -f secrets/lab/pentest.json ]; then
    echo "A construir as imagens e a arrancar o laboratório (a 1.ª vez demora)..."
    docker compose -f deploy/compose.yaml -f deploy/lab/compose.lab.yaml build
    bash deploy/lab/pentest.sh down >/dev/null 2>&1 || true
    bash deploy/lab/pentest.sh up
  fi
fi

exec python3 -I deploy/tests/dominio_real.py "$ACAO" "$DOMINIO"
