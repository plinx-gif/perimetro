#!/usr/bin/env bash
# Valida as receitas de correção (ADR 0046) com os servidores reais: caddy validate,
# nginx -t e httpd -t, cada receita num ficheiro; os comandos com bash -n; as zonas DNS
# com o dnspython. Uma receita que não carrega num servidor real falha o CI.
#
#   bash deploy/tests/correcoes.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CADDY_IMAGE=$(grep -m1 -o 'caddy:[^ ]*' "$ROOT/deploy/docker/web.Dockerfile")
NGINX_IMAGE="nginx:1.29.8-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
HTTPD_IMAGE="httpd:2.4.72-alpine@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34"
PYTHON="${PYTHON:-python3}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
chmod 0755 "$WORK"

"$PYTHON" "$ROOT/deploy/tests/correcoes_gerar.py" "$WORK"

for f in "$WORK"/comandos/*.sh; do
  bash -n "$f"
done

# Sem rede, só de leitura, sem capacidades e sem root: só se lê a configuração.
run() {
  docker run --rm --network none --read-only --cap-drop ALL --user 65534:65534 \
    --tmpfs /tmp:uid=65534 --tmpfs /var/cache/nginx:uid=65534 --tmpfs /usr/local/apache2/logs:uid=65534 \
    -v "$WORK:/c:ro" --entrypoint /bin/sh "$1" -c "$2"
}

run "$CADDY_IMAGE" 'set -e; for f in /c/caddy/*.Caddyfile; do
  caddy validate --adapter caddyfile --config "$f" >/dev/null 2>/tmp/err || { echo "$f"; cat "$f"; cat /tmp/err; exit 1; }
done'
run "$NGINX_IMAGE" 'set -e; for f in /c/nginx/*.conf; do
  nginx -q -t -c "$f" -e /dev/stderr 2>/tmp/err || { echo "$f"; cat "$f"; cat /tmp/err; exit 1; }
done'
run "$HTTPD_IMAGE" 'set -e; for f in /c/apache/*.conf; do
  httpd -t -f "$f" 2>/tmp/err || { echo "$f"; cat "$f"; cat /tmp/err; exit 1; }
done'
echo "Receitas de correção: todas válidas nos servidores reais."
