#!/usr/bin/env bash
# Pré-requisitos do anfitrião da zona de scan (root). Idempotente.
# br_netfilter faz o tráfego entre contentores da MESMA bridge passar pelos hooks IP do
# netfilter; sem ele, a tabela inet perimetro_scan não vê o movimento lateral entre
# workers, resolver e alvo do lab. Persistir em produção:
#   echo br_netfilter > /etc/modules-load.d/perimetro.conf
#   printf 'net.bridge.bridge-nf-call-iptables=1\nnet.bridge.bridge-nf-call-ip6tables=1\n' \
#     > /etc/sysctl.d/90-perimetro.conf
set -euo pipefail
[ -e /proc/sys/net/bridge/bridge-nf-call-iptables ] || modprobe br_netfilter
sysctl -q -w net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1
for k in net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables; do
  if [ "$(sysctl -n "$k")" != "1" ]; then
    echo "FALHA: $k tem de ser 1" >&2
    exit 1
  fi
done
