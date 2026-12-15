#!/usr/bin/env bash
# Exceção nftables do laboratório (só lab, precisa de root). Aplica-se DEPOIS de
# nftables/scan-egress.nft. Acrescenta, antes do bloqueio de redes privadas, uma regra
# que aceita o alvo do lab APENAS se o par (worker, alvo) também estiver no conjunto
# dinâmico do plano (@allowed_v4): sem um plano em modo lab aceite pelo egress, o alvo
# continua bloqueado, e cada worker só lá chega com as suas ferramentas.
set -euo pipefail
LAB_IP="${LAB_IP:-172.31.250.100}"

nft add set inet perimetro_scan lab_v4 '{ type ipv4_addr; }'
nft add element inet perimetro_scan lab_v4 "{ $LAB_IP }"
handle="$(nft -a list chain inet perimetro_scan forward \
  | awk '/ip daddr @blocked_v4/ {print $NF; exit}')"
[ -n "$handle" ] || { echo "regra blocked_v4 não encontrada" >&2; exit 1; }
nft insert rule inet perimetro_scan forward position "$handle" \
  ip daddr @lab_v4 ip saddr . ip daddr @allowed_v4 counter accept comment '"perimetro-lab"'
nft -a list chain inet perimetro_scan forward | grep -n "perimetro-lab\|blocked_v4"
