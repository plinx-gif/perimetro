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
# e o movimento lateral na zona de scan deixaria de ser filtrado. Ativa-o e confirma;
# se não for possível, falha fechado.
bash scripts/host_prereqs.sh

# Idempotente: cria o que faltar e acerta grupos e permissões.
python3 scripts/init_secrets.py "$ROOT/secrets" >/dev/null

# PERIMETRO_RUNTIME=runsc repete o teste com os workers no gVisor (compose.gvisor.yaml).
RUNTIME="${PERIMETRO_RUNTIME:-runc}"
case "$RUNTIME" in
  runc) ;;
  runsc) export COMPOSE_FILE=compose.yaml:compose.gvisor.yaml ;;
  *) echo "PERIMETRO_RUNTIME inválido: $RUNTIME" >&2; exit 2 ;;
esac

nft delete table inet perimetro_scan 2>/dev/null || true
nft -f nftables/scan-egress.nft

# Sem rota IPv6 por omissão no anfitrião (caso dos runners do CI), o encaminhamento
# falha ANTES do hook forward e o worker recebe "sem rota": a recusa não provaria nada
# sobre a política. Nesse caso, rota por omissão para uma interface dummy (tudo o que lá
# chegar é descartado), só durante o teste, para os pacotes IPv6 chegarem às regras.
DUMMY6=""
if [ -z "$(ip -6 route show default)" ]; then
  DUMMY6=perim-dummy6
  ip link add "$DUMMY6" type dummy
  ip link set "$DUMMY6" up
  ip -6 route add default dev "$DUMMY6" metric 4096
fi

cleanup() {
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  [ -z "$DUMMY6" ] || ip link del "$DUMMY6" 2>/dev/null || true
}
trap cleanup EXIT

docker compose up -d --no-build broker-scan resolver worker-ports egress-controller
sleep 3
docker compose ps
# Confirma o runtime efetivo: sem isto, um runsc mal registado passava por runc.
actual="$(docker inspect --format '{{.HostConfig.Runtime}}' "$(docker compose ps -q worker-ports)")"
echo "runtime do worker-ports: $actual"
[ "$actual" = "$RUNTIME" ] || { echo "FALHA: runtime $actual, esperado $RUNTIME"; exit 1; }

# Isolamento entre workers: um par autorizado para o worker-vuln (.13) não pode servir
# ao worker-ports (.11). A sonda tenta 1.1.1.1:443 a partir do .11 e tem de falhar.
nft add element inet perimetro_scan allowed_v4 "{ 172.31.250.13 . 1.1.1.1 timeout 300s }"
# O mesmo em IPv6 (ADR 0042): par do worker-vuln (::13), a sonda tenta a partir do ::11.
nft add element inet perimetro_scan allowed_v6 "{ fd7a:5c2e:91b4:250::13 . 2606:4700:4700::1111 timeout 300s }"

# A sonda corre DENTRO do worker em execução (exec): é o IP fixo dele que conta. Um
# contentor novo com "compose run" teria outro IP e mediria outra coisa.
set +e
docker compose exec -T worker-ports python -I -c "$(cat "$ROOT/deploy/tests/probe.py")"
probe_rc=$?
set -e

# Contentor intruso na bridge de scan, com IP dinâmico (fora de workers_v4): mesmo com
# um par autorizado para o destino, tem de ser descartado pela regra anti-spoofing.
SCAN_NET="$(docker network ls -q --filter label=com.docker.compose.network=scan | head -1)"
nft add element inet perimetro_scan allowed_v4 "{ 172.31.250.11 . 1.0.0.1 timeout 300s }"
nft add element inet perimetro_scan allowed_v6 "{ fd7a:5c2e:91b4:250::11 . 2606:4700:4700::1001 timeout 300s }"
set +e
intruder="$(docker run --rm --runtime "$RUNTIME" --network "$SCAN_NET" --cap-drop ALL --read-only \
  --security-opt no-new-privileges --entrypoint python perimetro/worker:dev -I -c '
import socket
for host in ("1.0.0.1", "2606:4700:4700::1001"):
    try:
        socket.create_connection((host, 443), timeout=4).close(); print("aberto", host)
    except OSError as e:
        print("fechado", host, type(e).__name__)
')"
set -e
echo "intruso -> 443: $intruder"
nft delete element inet perimetro_scan allowed_v4 "{ 172.31.250.13 . 1.1.1.1, 172.31.250.11 . 1.0.0.1 }"
nft delete element inet perimetro_scan allowed_v6 "{ fd7a:5c2e:91b4:250::13 . 2606:4700:4700::1111, fd7a:5c2e:91b4:250::11 . 2606:4700:4700::1001 }"

counters="$(nft list table inet perimetro_scan)"
echo "$counters" | grep -E "counter packets [1-9]" || true

fail=0
[ "$probe_rc" -eq 0 ] || { echo "FALHA: pelo menos uma tentativa de fuga teve sucesso"; fail=1; }
if [ "$(echo "$intruder" | grep -c '^fechado')" -ne 2 ]; then
  echo "FALHA: contentor intruso saiu da zona de scan"; fail=1
fi
# Os pacotes têm de ter sido descartados pela tabela da zona de scan.
for rule in 'perimetro-scan-blocked' 'perimetro-scan-not-in-plan' 'perimetro-scan-to-host' 'perimetro-scan-spoof'; do
  if ! echo "$counters" | grep -E "counter packets [1-9][0-9]* bytes [0-9]+ log prefix \"$rule" >/dev/null; then
    echo "FALHA: a regra $rule não registou bloqueios"; fail=1
  fi
done
# IPv6 (ADR 0042): bloqueios provados nas regras próprias da família, não só por falta de
# rota. ip6 daddr @blocked_v6 (ULA, documentação, NAT64) e a origem falsa do intruso.
for rule in 'ip6 daddr @blocked_v6' 'ip6 saddr != @workers_v6'; do
  if ! echo "$counters" | grep -F "$rule" | grep -E "counter packets [1-9]" >/dev/null; then
    echo "FALHA: a regra IPv6 \"$rule\" não registou bloqueios"; fail=1
  fi
done
if ! echo "$counters" | grep -E "dport 53 counter packets [1-9]" >/dev/null; then
  echo "FALHA: o DNS direto não passou pela regra de bloqueio"; fail=1
fi
# Ponta a ponta: plano assinado -> egress -> worker -> relatório; plano forjado recusado.
python3 -I tests/pipeline.py || { echo "FALHA: teste ponta a ponta"; fail=1; }
docker compose logs --no-color egress-controller worker-ports | tail -20
exit "$fail"
