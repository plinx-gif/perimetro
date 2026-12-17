#!/usr/bin/env bash
# Exceção nftables do laboratório (só lab, precisa de root). Aplica-se DEPOIS de
# nftables/scan-egress.nft. Acrescenta, antes do bloqueio de redes privadas de cada
# família, uma regra que aceita o alvo do lab APENAS se o par (worker, alvo) também
# estiver no conjunto dinâmico do plano (@allowed_v4 ou @allowed_v6): sem um plano em
# modo lab aceite pelo egress, o alvo continua bloqueado, e cada worker só lá chega com
# as suas ferramentas.
set -euo pipefail
LAB_IP="${LAB_IP:-172.31.250.100}"
LAB_IP6="${LAB_IP6:-fd7a:5c2e:91b4:250::100}"

exception() { # família (4|6), IP do alvo
  local v="$1" ip="$2" match handle
  if [ "$v" = 4 ]; then match="ip"; else match="ip6"; fi
  nft add set inet perimetro_scan "lab_v$v" "{ type ipv${v}_addr; }"
  nft add element inet perimetro_scan "lab_v$v" "{ $ip }"
  handle="$(nft -a list chain inet perimetro_scan forward \
    | awk -v r="$match daddr @blocked_v$v" 'index($0, r) {print $NF; exit}')"
  [ -n "$handle" ] || { echo "regra blocked_v$v não encontrada" >&2; exit 1; }
  nft insert rule inet perimetro_scan forward position "$handle" \
    "$match" daddr "@lab_v$v" "$match" saddr . "$match" daddr "@allowed_v$v" \
    counter accept comment '"perimetro-lab"'
}

exception 4 "$LAB_IP"
exception 6 "$LAB_IP6"
nft -a list chain inet perimetro_scan forward | grep -n "perimetro-lab\|blocked_v"
