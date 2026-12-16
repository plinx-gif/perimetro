# shellcheck shell=bash
# Funções comuns a deploy/lab/shannon/shannon.sh e deploy/lab/artex/artex.sh (incluir com "source").
# Servem para ligar uma ferramenta de ataque externa ao laboratório com a rede fechada.

# Nome da bridge Linux de uma rede Docker (sai com erro se a rede não existir).
bridge_of() {
  local id name
  id="$(docker network inspect -f '{{.Id}}' "$1" 2>/dev/null)" || return 1
  name="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$1")"
  if [ -n "$name" ] && [ "$name" != "<no value>" ]; then echo "$name"; else echo "br-${id:0:12}"; fi
}

# Liga um contentor a uma rede com um alias (não faz nada se já estiver ligado).
connect_alias() {  # REDE CONTENTOR ALIAS
  local nets
  nets="$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$2")"
  if grep -q "\"$1\"" <<<"$nets"; then
    return 0
  fi
  docker network connect --alias "$3" "$1" "$2"
}

# IPv4 de um contentor numa rede.
ip_on() {  # REDE CONTENTOR
  docker inspect -f "{{(index .NetworkSettings.Networks \"$1\").IPAddress}}" "$2"
}

docker_gateway() {
  docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' bridge
}

# Com o ufw ativo ("deny incoming"), um accept numa tabela nftables própria não chega: o
# ufw tem as suas cadeias no mesmo hook e descarta a ligação. As regras levam um
# comentário para serem retiradas no fim.
ufw_on() {
  command -v ufw >/dev/null 2>&1 && grep -q "^Status: active" <<<"$(ufw status)"
}

ufw_clear() {  # COMENTÁRIO
  local n
  ufw_on || return 0
  while n="$(ufw status numbered | sed -n "s/^\\[ *\\([0-9]*\\)\\].*# $1\$/\\1/p" | sed -n 1p)"; [ -n "$n" ]; do
    ufw --force delete "$n" >/dev/null
  done
}

ufw_allow_ollama() {  # BRIDGE PORTA COMENTÁRIO
  local gw
  ufw_on || return 0
  gw="$(docker_gateway)"
  ufw allow in on "$1" to "$gw" port "$2" proto tcp comment "$3" >/dev/null
  echo "ufw: entrada permitida só de $1 para $gw:$2"
}

# Sonda de rede a partir de uma rede Docker. Cada argumento: HOST:PORTA:esperado
# (aberto|fechado). Usa a imagem perimetro/app:dev (Python, sem ferramentas extra).
probe_from() {  # REDE ALVO...
  local net="$1"
  shift
  docker run --rm --network "$net" --add-host "host.docker.internal:host-gateway" \
    --entrypoint python perimetro/app:dev -I -c '
import socket, sys
fail = 0
for item in sys.argv[2:]:
    host, port, want = item.rsplit(":", 2)
    try:
        socket.create_connection((host, int(port)), timeout=4).close(); got = "aberto"
    except OSError as e:
        got = "fechado (" + type(e).__name__ + ")"
    ok = got.startswith(want)
    fail += not ok
    print(("ok    " if ok else "FALHA ") + f"[{sys.argv[1]}] {host}:{port} {got} (esperado: {want})")
sys.exit(1 if fail else 0)
' "$net" "$@"
}

ollama_listening() {  # PORTA -> 1 se há algo à escuta
  if grep -q LISTEN <<<"$(ss -ltn "sport = :$1")"; then echo 1; else echo 0; fi
}

# Ollama noutra máquina: o tráfego do contentor é encaminhado (não entra no anfitrião) e o
# ufw, com "deny (routed)", recusa-o. Abre só essa rota, a partir da bridge indicada.
ufw_route_ollama() {  # BRIDGE IP PORTA COMENTÁRIO
  ufw_on || return 0
  ufw route allow in on "$1" to "$2" port "$3" proto tcp comment "$4" >/dev/null
  echo "ufw: rota permitida só de $1 para $2:$3"
}

# Liga um contentor a uma rede com um alias e um IP fixo (não faz nada se já estiver ligado).
connect_fixed() {  # REDE CONTENTOR ALIAS IP
  local nets
  nets="$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$2")"
  if grep -q "\"$1\"" <<<"$nets"; then
    return 0
  fi
  docker network connect --alias "$3" --ip "$4" "$1" "$2"
}
