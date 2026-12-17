#!/usr/bin/env bash
# Backup cifrado e reposição real (ADR 0020), com a stack do laboratório a correr e os
# dados criados pelo api_e2e.py:
#   1. backup cifrado para a chave pública; o ficheiro não tem texto em claro;
#   2. reposição numa BD nova; contagens e somas de controlo iguais às da original;
#   3. RLS forçada nas tabelas repostas; as provas abrem com a KEK no processador;
#   4. rotação da KEK na BD reposta pelo papel de manutenção; a KEK antiga deixa de abrir.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
export COMPOSE_FILE=compose.yaml:lab/compose.lab.yaml
DB=perimetro_reposta
WORK="$(mktemp -d)"
ROT="$ROOT/secrets/lab/kek-rotacao.b64"
psql() { docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 -tA "$@"; }
# Os serviços que escrevem na BD param durante o teste: a comparação tabela a tabela
# exige que nada mude entre o backup e a reposição (o pg_dump é consistente por si).
WRITERS=(api bff orchestrator processor notifier intel)
cleanup() {
  psql -d postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$WORK" "$ROT"
  docker compose start "${WRITERS[@]}" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker compose stop "${WRITERS[@]}" >/dev/null 2>&1
rc=0
ok() { echo "ok    $*"; }
falha() { echo "FALHA $*"; rc=1; }

python3 scripts/backup.py criar "$WORK/perimetro.pbk"
if grep -qa "alvo.example.com" "$WORK/perimetro.pbk" || grep -qa "CREATE TABLE" "$WORK/perimetro.pbk"; then
  falha "o backup tem texto em claro"
else
  ok "backup cifrado ($(stat -c %s "$WORK/perimetro.pbk") bytes, sem texto em claro)"
fi
[ "$(stat -c %a "$WORK/perimetro.pbk")" = "600" ] && ok "ficheiro de backup 0600" || falha "permissões do backup"

# Um backup adulterado é recusado e não deixa BD meio reposta.
# Inverte um bit a meio do ficheiro (um byte fixo podia já ter o valor escrito).
python3 - "$WORK/perimetro.pbk" "$WORK/adulterado.pbk" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[len(data) // 2] ^= 0x01
open(sys.argv[2], "wb").write(bytes(data))
PY
if python3 scripts/backup.py repor "$WORK/adulterado.pbk" "$ROOT/secrets/backup-key.pem" "$DB" 2>/dev/null; then
  falha "backup adulterado foi reposto"
else
  exists=$(psql -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = '$DB'")
  [ "$exists" = "0" ] && ok "backup adulterado recusado, sem BD meio reposta" || falha "ficou BD meio reposta"
fi

python3 scripts/backup.py repor "$WORK/perimetro.pbk" "$ROOT/secrets/backup-key.pem" "$DB"
tables=$(psql -d perimetro -c "SELECT tablename FROM pg_tables WHERE schemaname IN ('perimetro') ORDER BY 1")
diff_found=0
for t in $tables; do
  q="SELECT count(*) || ':' || coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '') FROM perimetro.$t x"
  a=$(psql -d perimetro -c "$q"); b=$(psql -d "$DB" -c "$q")
  [ "$a" = "$b" ] || { echo "  diferença em $t: $a vs $b"; diff_found=1; }
done
[ "$diff_found" = 0 ] && ok "reposição idêntica à original ($(echo $tables | wc -w) tabelas)" || falha "reposição diferente"
unforced=$(psql -d "$DB" -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'perimetro' AND c.relkind = 'r' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)")
[ "$unforced" = "0" ] && ok "RLS forçada em todas as tabelas repostas" || falha "tabelas sem RLS forçada: $unforced"

orgs=$(psql -d "$DB" -c "SELECT string_agg(id::text, ' ') FROM perimetro.organizations")
# shellcheck disable=SC2086
out=$(docker compose run --rm --no-deps -T -e PERIMETRO_DB_NAME=$DB processor perimetro.db.verify_restore $orgs)
echo "$out"
n=$(echo "$out" | sed -n 's/^provas decifradas na BD reposta: //p')
[ -n "$n" ] && [ "$n" -gt 0 ] && ok "provas abertas com a KEK na BD reposta ($n)" || falha "provas não abriram"

# Rotação da KEK na BD reposta (papel de manutenção, KEK nova montada só para isto).
python3 -c 'import base64,os; print(base64.b64encode(os.urandom(32)).decode())' > "$ROT"
chown 10001:10001 "$ROT"; chmod 0400 "$ROT"
KEK_RUN=(-v "$ROOT/secrets/kek.b64:/run/secrets/kek:ro" -v "$ROT:/run/secrets/kek_nova:ro")
docker compose run --rm --no-deps -T "${KEK_RUN[@]}" -e PERIMETRO_DB_NAME=$DB \
  -e PERIMETRO_KEK_FILE=/run/secrets/kek -e PERIMETRO_KEK_ID=kek-1 \
  -e PERIMETRO_NEW_KEK_FILE=/run/secrets/kek_nova -e PERIMETRO_NEW_KEK_ID=kek-2 \
  db-init perimetro.db.cli rotate-kek || falha "rotação da KEK"
left=$(psql -d "$DB" -c "SELECT count(*) FROM perimetro.tenant_keys WHERE kek_id <> 'kek-2'")
[ "$left" = "0" ] && ok "todas as DEK re-embrulhadas com a KEK nova" || falha "DEK por rodar: $left"
# shellcheck disable=SC2086
out=$(docker compose run --rm --no-deps -T "${KEK_RUN[@]}" -e PERIMETRO_DB_NAME=$DB \
  -e PERIMETRO_KEK_FILE=/run/secrets/kek_nova -e PERIMETRO_KEK_ID=kek-2 \
  processor perimetro.db.verify_restore $orgs)
[ "$(echo "$out" | sed -n 's/^provas decifradas na BD reposta: //p')" = "$n" ] \
  && ok "as mesmas $n provas abrem com a KEK nova" || falha "provas após rotação: $out"
# shellcheck disable=SC2086
if docker compose run --rm --no-deps -T -e PERIMETRO_DB_NAME=$DB processor \
    perimetro.db.verify_restore $orgs >/dev/null 2>&1; then
  falha "a KEK antiga ainda abre as DEK rodadas"
else
  ok "a KEK antiga já não abre as DEK rodadas"
fi
exit "$rc"
