#!/usr/bin/env bash
# Feeds KEV e EPSS nos contentores reais (ADR 0033), com a stack do laboratório a correr:
#   1. o serviço intel importa um KEV e um EPSS de teste (sem rede, como numa instalação
#      isolada) com o seu papel e o seu segredo, e reavalia;
#   2. uma versão mais antiga do KEV é recusada e a guardada fica;
#   3. a aplicação lê os feeds mas não os escreve;
#   4. o intel não chega ao broker de scan nem aos workers.
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_FILE=compose.yaml:lab/compose.lab.yaml
rc=0
ok() { echo "ok    $*"; }
falha() { echo "FALHA $*"; rc=1; }
psql() { docker compose exec -T postgres psql -U postgres -d perimetro -v ON_ERROR_STOP=1 -tA "$@"; }
intel() { docker compose exec -T intel python -I -m perimetro.intel.service "$@"; }

kev() {
  python3 -I - "$1" <<'PY'
import json, sys, datetime
today = datetime.date.today().isoformat()
rows = [("CVE-2024-21762", "Fortinet", "FortiOS", "2024-02-09", "Known"),
        ("CVE-2026-24858", "Fortinet", "Multiple Products", today, "Unknown")]
print(json.dumps({"catalogVersion": sys.argv[1], "dateReleased": today, "count": len(rows),
                  "vulnerabilities": [{"cveID": c, "vendorProject": v, "product": p,
                                       "dateAdded": d, "knownRansomwareCampaignUse": r}
                                      for c, v, p, d, r in rows]}))
PY
}

if kev 2026.12.17 | intel importar-kev /dev/stdin; then
  ok "KEV de teste importado pelo serviço intel"
else
  falha "importação do KEV"
fi
printf '#model_version:v2025.03.14,score_date:2026-12-16T00:00:00Z\ncve,epss,percentile\nCVE-2024-21762,0.94,0.99\n' \
  | gzip | intel importar-epss /dev/stdin && ok "EPSS de teste importado (gzip)" || falha "importação do EPSS"
[ "$(psql -c "SELECT version FROM perimetro_intel.feeds WHERE feed = 'kev'")" = "2026.12.17" ] \
  && ok "versão do KEV guardada" || falha "versão do KEV"

if kev 2026.01.01 | intel importar-kev /dev/stdin 2>/dev/null; then
  falha "KEV mais antigo aceite"
else
  [ "$(psql -c "SELECT version FROM perimetro_intel.feeds WHERE feed = 'kev'")" = "2026.12.17" ] \
    && ok "KEV mais antigo recusado; a versão guardada fica" || falha "versão do KEV mudou"
fi

app_pw=$(cat ../secrets/postgres_app.txt)
if docker compose exec -T -e PGPASSWORD="$app_pw" postgres psql -h 127.0.0.1 -U perimetro_app -d perimetro \
     -tAc "DELETE FROM perimetro_intel.kev" >/dev/null 2>&1; then
  falha "a aplicação conseguiu apagar o KEV"
else
  ok "a aplicação não escreve nos feeds"
fi
n=$(docker compose exec -T -e PGPASSWORD="$app_pw" postgres psql -h 127.0.0.1 -U perimetro_app -d perimetro \
     -tAc "SELECT count(*) FROM perimetro_intel.kev")
[ "$n" = "2" ] && ok "a aplicação lê o KEV ($n entradas)" || falha "leitura do KEV pela aplicação ($n)"

broker=$(docker compose exec -T intel python -I -c '
import socket
for host, port in (("172.31.252.10", 6379), ("172.31.250.13", 443), ("172.31.250.53", 53)):
    try:
        socket.create_connection((host, port), timeout=2).close()
        print("ALCANCADO", host)
    except OSError:
        pass
' || true)
[ -z "$broker" ] && ok "o intel não chega ao broker de scan nem à zona de scan" || falha "intel na zona de scan: $broker"

intel reavaliar && ok "reavaliação nos contentores reais" || falha "reavaliação"
exit "$rc"
