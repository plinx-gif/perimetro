#!/usr/bin/env bash
# Fugas de credenciais (HIBP, ADR 0040) ponta a ponta, sem pagar a API: o serviço intel
# real fala por HTTPS com o simulador lab/hibp_mock.py, que imita a API v3. Corre com a
# stack do laboratório em pé e os dados do seed_lab.py (example.com verificado na Lab A).
#
# 1. chave certa: um achado "fuga-credenciais" P2 no domínio verificado; os endereços
#    (ceo, rh, ...) não ficam na BD; o título da fuga é limpo antes de entrar;
# 2. só domínios verificados são consultados (example.org da Lab B não), a chave vai só
#    na pesquisa por domínio (não no catálogo público) e nunca aparece nos registos;
# 3. chave errada (401), limite (429), resposta acima do teto e JSON partido: o intel
#    não cai, regista o aviso e não estraga o achado existente.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
export COMPOSE_FILE=compose.yaml:lab/compose.lab.yaml
rc=0
ok() { echo "ok    $*"; }
fail() { echo "FALHA $*"; rc=1; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else fail "$what"; fi; }
psql_q() { docker compose exec -T postgres psql -U postgres -d perimetro -tAc "$1"; }
mode() { python3 -I -c "import sys; sys.path.insert(0, 'tests'); from lab_support import set_hibp_mode; set_hibp_mode(*sys.argv[1:])" "$@"; }
leaks() { docker compose exec -T -e PERIMETRO_HIBP_PAUSE_SECONDS=0 intel python -I -m perimetro.intel.service fugas; }
count() { psql_q "SELECT count(*) FROM perimetro.findings WHERE rule = 'fuga-credenciais'"; }

key="lab-$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')"
printf '%s' "$key" > "$ROOT/secrets/hibp_key.txt"  # chave falsa, só deste laboratório
mode normal "$key"
docker compose up -d --no-deps lab-hibp >/dev/null 2>&1
sleep 2
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)

check "consulta ao simulador do HIBP com a chave certa" leaks
row=$(psql_q "SELECT d.name, f.tier, f.rationale::text FROM perimetro.findings f JOIN perimetro.domains d ON d.id = f.domain_id WHERE f.rule = 'fuga-credenciais'")
echo "      achado: ${row:0:300}"
check "achado fuga-credenciais P2 em example.com" grep -q "^example.com|P2|" <<<"$row"
dump=$(docker compose exec -T postgres pg_dump -U postgres --data-only -n perimetro perimetro)
check "endereços das contas (ceo, rh, antigo) não guardados na BD" \
  bash -c '! grep -Eq "\"(ceo|rh|antigo)\"|(ceo|rh|antigo)@example\.com" <<<"$1"' _ "$dump"
check "título da fuga limpo (sem caracteres de controlo)" bash -c '! grep -q $'"'"'\x07'"'"' <<<"$1"' _ "$row"

log=$(docker compose logs --no-color --no-log-prefix lab-hibp | grep '^HIBP ')
echo "$log" | sed 's/^/      /' | tail -6
check "só o domínio verificado foi consultado (example.org da Lab B não)" \
  bash -c 'grep -q "breacheddomain/example.com" <<<"$1" && ! grep -q "example.org" <<<"$1"' _ "$log"
check "a chave vai só na pesquisa por domínio, não no catálogo público" \
  bash -c 'grep -q "/breaches chave=nao" <<<"$1" && ! grep -q "breacheddomain.*chave=nao" <<<"$1"' _ "$log"
check "a chave nunca aparece nos registos do intel" \
  bash -c '! docker compose logs --no-color intel | grep -qF "$1"' _ "$key"

# Respostas hostis ou erros: o achado existente fica como está.
before=$(count)
for m in 401 429 grande lixo; do
  if [ "$m" = 401 ]; then mode normal "outra-chave"; else mode "$m" "$key"; fi
  if out=$(leaks 2>&1); then
    check "HIBP '$m': o intel não cai e o achado fica ($(count) de $before)" test "$(count)" = "$before"
    check "HIBP '$m': aviso registado ($(grep -o '"motivo":"[^"]*"' <<<"$out" | head -1))" \
      grep -q "HIBP sem resposta útil" <<<"$out"
  else
    fail "HIBP '$m': o intel terminou com erro ($out)"
  fi
done
log=$(docker compose logs --no-color --no-log-prefix --since "$since" lab-hibp | grep '^HIBP ')
check "o simulador respondeu 401 e 429 ao intel" bash -c 'grep -q "> 401" <<<"$1" && grep -q "> 429" <<<"$1"' _ "$log"
mode normal "$key"
: > "$ROOT/secrets/hibp_key.txt"
exit "$rc"
