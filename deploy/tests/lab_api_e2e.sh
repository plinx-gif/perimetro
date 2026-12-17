#!/usr/bin/env bash
# Stack completa (core + zona de scan + laboratório): ponta a ponta pela API e pelo
# painel, auditoria com o IP real e ZAP baseline.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
COMPOSE=(docker compose -f compose.yaml -f lab/compose.lab.yaml)

bash scripts/host_prereqs.sh
python3 scripts/init_secrets.py "$ROOT/secrets" >/dev/null
python3 -I tests/lab_support.py prepare
nft delete table inet perimetro_scan 2>/dev/null || true
nft -f nftables/scan-egress.nft
bash lab/lab-nft.sh

cleanup() { "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

"${COMPOSE[@]}" up -d --no-build
sleep 5
"${COMPOSE[@]}" ps -a

rc=0
python3 -I tests/api_e2e.py || rc=$?
# Feeds KEV e EPSS nos contentores reais, papel próprio e isolamento (ADR 0033).
bash tests/intel_e2e.sh || rc=1
# Backup cifrado, reposição real, provas com a KEK e rotação da KEK (ADR 0020).
bash tests/backup_restore.sh || rc=1
# Os serviços parados pelo teste de backup voltam antes do ZAP.
for _ in $(seq 60); do curl -sf http://127.0.0.1:8000/healthz >/dev/null && break; sleep 1; done
# ZAP ativo e autenticado contra a API (usa os dados criados pelo api_e2e.py).
python3 -I tests/zap_api.py || rc=1

# Pelo Caddy e pelo BFF, a partir de um contentor na rede edge (como um browser).
out=$("${COMPOSE[@]}" --profile e2e run --rm --no-deps lab-client /opt/tests/bff_e2e.py) || rc=1
echo "$out"
client_ip=$(echo "$out" | sed -n 's/^IP_CLIENTE=//p')
audited=$("${COMPOSE[@]}" exec -T postgres psql -U postgres -d perimetro -tAc \
  "SELECT host(source_ip) FROM perimetro.audit_log WHERE action = 'domain.create' AND target = 'example.org'")
if [ -n "$client_ip" ] && [ "$audited" = "$client_ip" ]; then
  echo "ok    auditoria com o IP real do cliente ($audited); X-Forwarded-For forjado ignorado"
else
  echo "FALHA auditoria: '$audited' em vez de '$client_ip'"
  rc=1
fi
# Varrimento passivo do ZAP pelo Caddy (falha com avisos não revistos).
bash tests/zap_baseline.sh || rc=1
# Ataques dirigidos: tokens forjados, outra organização, sqlmap, ffuf e nuclei (3.4).
if [ -n "${SQLMAP:-}" ] && [ -n "${FFUF:-}" ] && [ -n "${WORDLIST:-}" ]; then
  bash tests/attack_lab.sh || rc=1
else
  echo "aviso ferramentas de ataque não indicadas (SQLMAP, FFUF, WORDLIST); 3.4 não corrido"
  [ -z "${GITHUB_ACTIONS:-}" ] || rc=1
fi
# CIS Docker Benchmark (imagens e contentores), se o docker-bench-security estiver instalado.
if [ -n "${DOCKER_BENCH:-}" ]; then
  bash tests/docker_bench.sh || rc=1
else
  echo "aviso docker-bench-security não indicado (DOCKER_BENCH); CIS não corrido"
  [ -z "${GITHUB_ACTIONS:-}" ] || rc=1
fi
# TLS do Caddy com testssl.sh (nota A+ e sem achados por rever), se estiver instalado.
if [ -n "${TESTSSL:-}" ]; then
  bash tests/tls_audit.sh || rc=1
else
  echo "aviso testssl.sh não indicado (TESTSSL); auditoria TLS não corrida"
  # No CI (GITHUB_ACTIONS chega pelo sudo env) a auditoria é obrigatória.
  [ -z "${GITHUB_ACTIONS:-}" ] || rc=1
fi
"${COMPOSE[@]}" logs --no-color db-init api bff caddy lab-idp orchestrator processor intel egress-controller | tail -60
exit "$rc"
