#!/usr/bin/env bash
# Teste de "worker comprometido" em contentores reais (precisa de root: nftables).
#
# 1. carrega a tabela nftables da zona de scan e zera os contadores;
# 2. arranca broker, resolver e um worker com o Compose de produção;
# 3. corre deploy/tests/probe.py DENTRO do worker (execução de código do atacante);
# 4. corre o teste ponta a ponta (deploy/tests/pipeline.py);
# 5. exige que todas as tentativas falhem E que os bloqueios apareçam nos contadores
#    nftables (prova de que foi a política, e não a falta de rede, a bloquear).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"

# Sem br_netfilter, o tráfego entre contentores da mesma bridge não passa pelo nftables
# e o movimento lateral na zona de scan deixaria de ser filtrado. Falha fechado.
if [ "$(sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null)" != "1" ]; then
  echo "FALHA: net.bridge.bridge-nf-call-iptables tem de ser 1 (modprobe br_netfilter)"; exit 1
fi

# Idempotente: cria o que faltar e acerta grupos e permissões.
python3 scripts/init_secrets.py "$ROOT/secrets" >/dev/null

nft delete table inet perimetro_scan 2>/dev/null || true
nft -f nftables/scan-egress.nft

cleanup() { docker compose down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker compose up -d --no-build broker-scan resolver worker-ports egress-controller
sleep 3
docker compose ps

set +e
docker compose run --rm --no-deps -T \
  -v "$ROOT/deploy/tests/probe.py:/probe/probe.py:ro" \
  --entrypoint python worker-ports -I /probe/probe.py
probe_rc=$?
set -e

counters="$(nft list table inet perimetro_scan)"
echo "$counters" | grep -E "counter packets [1-9]" || true

fail=0
[ "$probe_rc" -eq 0 ] || { echo "FALHA: pelo menos uma tentativa de fuga teve sucesso"; fail=1; }
# Os pacotes têm de ter sido descartados pela tabela da zona de scan.
for rule in 'perimetro-scan-blocked' 'perimetro-scan-not-in-plan' 'perimetro-scan-to-host'; do
  if ! echo "$counters" | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ log prefix \"$rule" >/dev/null; then
    echo "FALHA: a regra $rule não registou bloqueios"; fail=1
  fi
done
if ! echo "$counters" | grep -E "dport 53 counter packets [1-9]" >/dev/null; then
  echo "FALHA: o DNS direto não passou pela regra de bloqueio"; fail=1
fi
# Ponta a ponta: plano assinado -> egress -> worker -> relatório; plano forjado recusado.
python3 -I tests/pipeline.py || { echo "FALHA: teste ponta a ponta"; fail=1; }
docker compose logs --no-color egress-controller worker-ports | tail -20
exit "$fail"
