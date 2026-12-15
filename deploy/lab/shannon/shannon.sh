#!/usr/bin/env bash
# Liga o Shannon (KeygraphHQ) ao laboratório do Perímetro com a rede fechada (docs/shannon.md).
#
#   sudo bash deploy/lab/shannon/shannon.sh rede       # depois de "pentest.sh up" e de "docker compose up -d" no clone do Shannon
#   sudo bash deploy/lab/shannon/shannon.sh verificar  # prova: lab acessível, Internet e anfitrião fechados
#   sudo bash deploy/lab/shannon/shannon.sh imagem     # imagem do worker que confia na CA do laboratório
#   sudo bash deploy/lab/shannon/shannon.sh limpar
#
# A rede "shannon-net" é criada pelo próprio Shannon. Este script:
# 1. liga o Caddy e o IdP do laboratório a essa rede, com os nomes reais
#    (perimetro.lab.invalid e idp.lab.invalid);
# 2. carrega a tabela nftables "perimetro_shannon": o que sai da bridge do Shannon só pode
#    ficar nela (Temporal e laboratório) ou ir à porta do Ollama no anfitrião. Internet,
#    IPv6 e o resto do anfitrião ficam fechados.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../../.. && pwd)"
NET=shannon-net
OLLAMA_PORT="${OLLAMA_PORT:-11434}"

bridge() {
  local id name
  id="$(docker network inspect -f '{{.Id}}' "$NET" 2>/dev/null)" \
    || { echo "a rede $NET não existe: corre primeiro \"docker compose up -d\" no clone do Shannon" >&2; exit 1; }
  name="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$NET")"
  if [ -n "$name" ] && [ "$name" != "<no value>" ]; then echo "$name"; else echo "br-${id:0:12}"; fi
}

# Com o ufw ativo ("deny incoming"), o accept da tabela abaixo não chega: o ufw tem as
# suas próprias cadeias no mesmo hook e descartava a ligação ao Ollama.
ufw_on() {
  command -v ufw >/dev/null 2>&1 && grep -q "^Status: active" <<<"$(ufw status)"
}

ufw_clear() {
  local n
  ufw_on || return 0
  while n="$(ufw status numbered | sed -n 's/^\[ *\([0-9]*\)\].*perimetro-shannon.*/\1/p' | sed -n 1p)"; [ -n "$n" ]; do
    ufw --force delete "$n" >/dev/null
  done
}

connect() {  # connect CONTENTOR ALIAS
  local nets
  nets="$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$1")"
  if grep -q "\"$NET\"" <<<"$nets"; then
    return 0
  fi
  docker network connect --alias "$2" "$NET" "$1"
}

case "${1:-}" in
  rede)
    br="$(bridge)"
    connect deploy-caddy-1 perimetro.lab.invalid
    connect deploy-lab-idp-1 idp.lab.invalid
    nft delete table inet perimetro_shannon 2>/dev/null || true
    nft -f - <<NFT
table inet perimetro_shannon {
  chain forward {
    type filter hook forward priority -1; policy accept;
    iifname "$br" oifname "$br" accept
    iifname "$br" counter log prefix "perimetro-shannon-saida " drop
  }
  chain input {
    type filter hook input priority -1; policy accept;
    iifname "$br" tcp dport $OLLAMA_PORT accept
    iifname "$br" ct state established,related accept
    iifname "$br" counter log prefix "perimetro-shannon-anfitriao " drop
  }
}
NFT
    if ufw_on; then
      gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' bridge)"
      ufw_clear
      ufw allow in on "$br" to "$gw" port "$OLLAMA_PORT" proto tcp comment perimetro-shannon >/dev/null
      echo "ufw: entrada permitida só de $br para $gw:$OLLAMA_PORT"
    fi
    echo "rede fechada na bridge $br (só o laboratório e o Ollama em :$OLLAMA_PORT)"
    ;;
  verificar)
    bridge >/dev/null
    gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' bridge)"
    docker run --rm --network "$NET" --add-host "host.docker.internal:host-gateway" \
      --entrypoint python perimetro/app:dev -I -c '
import socket, sys
def probe(host, port):
    try:
        socket.create_connection((host, port), timeout=4).close(); return "aberto"
    except OSError as e:
        return "fechado (" + type(e).__name__ + ")"
expected = [
    ("perimetro.lab.invalid", 443, "aberto"),
    ("idp.lab.invalid", 443, "aberto"),
    ("1.1.1.1", 443, "fechado"),
    ("host.docker.internal", 22, "fechado"),
]
if sys.argv[1] != "0":
    expected.append(("host.docker.internal", int(sys.argv[2]), "aberto"))
fail = 0
for host, port, want in expected:
    got = probe(host, port)
    ok = got.startswith(want)
    fail += not ok
    print(("ok    " if ok else "FALHA ") + f"{host}:{port} {got} (esperado: {want})")
sys.exit(1 if fail else 0)
' "$(grep -c LISTEN <<<"$(ss -ltn "sport = :$OLLAMA_PORT")" || true)" "$OLLAMA_PORT"
    echo "(gateway do Docker: $gw; o Ollama tem de escutar em $gw:$OLLAMA_PORT)"
    ;;
  imagem)
    docker image inspect shannon-worker >/dev/null 2>&1 \
      || { echo "falta a imagem shannon-worker: corre ./shannon build no clone do Shannon" >&2; exit 1; }
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp "$ROOT/secrets/lab/tls/ca.crt" "$tmp/lab-ca.crt"
    cp Dockerfile.ca "$tmp/Dockerfile"
    docker tag shannon-worker shannon-worker:original 2>/dev/null || true
    docker build -q -t shannon-worker --build-arg BASE=shannon-worker:original "$tmp"
    echo "shannon-worker passa a confiar na CA do laboratório (original em shannon-worker:original)"
    ;;
  limpar)
    nft delete table inet perimetro_shannon 2>/dev/null || true
    ufw_clear
    for c in deploy-caddy-1 deploy-lab-idp-1; do docker network disconnect "$NET" "$c" 2>/dev/null || true; done
    echo "rede do Shannon desligada do laboratório"
    ;;
  *)
    sed -n '2,8p' "$0" >&2
    exit 2
    ;;
esac
