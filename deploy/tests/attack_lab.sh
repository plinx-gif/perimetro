#!/usr/bin/env bash
# Ataques dirigidos ao laboratório (passo 3.4), com a stack em pé (ver lab_api_e2e.sh):
#   1. API: tokens forjados, outra organização em todas as rotas, sqlmap (attack_api.py);
#   2. ffuf ao Caddy: conteúdo escondido, rotas /auth e /api/v1;
#   3. nuclei (o mesmo binário e templates do worker) ao painel, a partir da rede edge.
# Ferramentas indicadas por variáveis: SQLMAP (sqlmap.py), FFUF (binário) e WORDLIST.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
: "${SQLMAP:?indicar o sqlmap.py em SQLMAP}" "${FFUF:?indicar o ffuf em FFUF}"
: "${WORDLIST:?indicar a lista de palavras em WORDLIST}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
rc=0
noproxy=(env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy)
site=perimetro.lab.invalid

SQLMAP="$SQLMAP" python3 -I tests/attack_api.py || rc=1

# --- ffuf ---------------------------------------------------------------------------
fuzz() {  # fuzz NOME CAMINHO [opções do ffuf]
  local name="$1" path="$2"
  shift 2
  "${noproxy[@]}" "$FFUF" -u "https://127.0.0.1:8443$path/FUZZ" -H "Host: $site" -sni "$site" \
    -w "$WORDLIST" -mc all -fc 404 -t 20 -rate 300 -s -of json -o "$out/$name.json" "$@" >/dev/null
}
# Tamanho do index.html do SPA (resposta a qualquer rota sem extensão).
spa=$(curl -s --noproxy '*' --cacert "$ROOT/secrets/lab/tls/ca.crt" \
  --resolve "$site:8443:127.0.0.1" -o /dev/null -w '%{size_download}' \
  "https://$site:8443/rota-que-nao-existe")
fuzz raiz "" -fs "$spa"
fuzz auth /auth
fuzz api /api/v1
python3 -I - "$out" <<'PY' || rc=1
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
def results(name):
    return json.loads((out / f"{name}.json").read_text())["results"]

failures = 0
def check(cond, what):
    global failures
    print(("ok    " if cond else "FALHA ") + what)
    failures += not cond

raiz = [r["input"]["FUZZ"] for r in results("raiz")]
check(not raiz, f"ffuf na raiz: nada além do painel {raiz[:10]}")
auth = sorted(r["input"]["FUZZ"] for r in results("auth"))
check(set(auth) <= {"callback", "login", "logout", "session"}, f"ffuf em /auth: só as rotas do BFF {auth}")
api = {(r["status"], r["length"]) for r in results("api")}
check(len(api) == 1 and next(iter(api))[0] == 401,
      f"ffuf em /api/v1: resposta única 401 para tudo, sem enumerar rotas {sorted(api)[:5]}")
sys.exit(1 if failures else 0)
PY

# --- nuclei --------------------------------------------------------------------------
docker run --rm --network deploy_edge --read-only --tmpfs /tmp:size=256m -e HOME=/tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --entrypoint /opt/perimetro/bin/nuclei perimetro/worker:dev \
  -u "https://$site" -t /opt/perimetro/nuclei-templates/v10.5.3 \
  -severity info,low,medium,high,critical -jsonl -silent -no-interactsh \
  -disable-update-check -omit-raw -rl 100 -c 25 -timeout 5 > "$out/nuclei.jsonl" 2> "$out/nuclei.err" || true
python3 -I - "$out/nuclei.jsonl" <<'PY' || rc=1
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
bad = 0
for row in rows:
    sev = row["info"]["severity"]
    tag = "info " if sev == "info" else "FALHA"
    bad += sev != "info"
    print(f"{tag} nuclei {sev} {row['template-id']} {row.get('matcher-name', '')}".rstrip())
print(("ok    " if not bad else "FALHA ") + f"nuclei ao painel: {len(rows)} resultados, {bad} low ou acima")
sys.exit(1 if bad else 0)
PY
exit "$rc"
