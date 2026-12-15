#!/usr/bin/env bash
# testssl.sh ao Caddy do laboratório (127.0.0.1:8443). Corre com a stack de laboratório
# já em pé (ver lab_api_e2e.sh). Exige nota global A+ e falha com qualquer achado LOW
# ou acima, WARN ou FATAL que não esteja aceite em lab/testssl/accepted.tsv.
#   TESTSSL=/caminho/testssl.sh bash tests/tls_audit.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
TESTSSL="${TESTSSL:?indicar o caminho do testssl.sh em TESTSSL}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

# Sem proxy: o alvo é local. --ip evita DNS para o nome do laboratório.
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy \
  bash "$TESTSSL" --quiet --color 0 --warnings off --ip 127.0.0.1 \
  --add-ca "$ROOT/secrets/lab/tls/ca.crt" --jsonfile "$out/tls.json" \
  perimetro.lab.invalid:8443 > "$out/tls.txt" 2>&1 || true

python3 -I - "$out/tls.json" lab/testssl/accepted.tsv <<'PY'
import json
import sys

findings = json.load(open(sys.argv[1], encoding="utf-8"))
accepted = {
    line.split("\t", 1)[0]
    for line in open(sys.argv[2], encoding="utf-8")
    if line.strip() and not line.startswith("#")
}
bad = [
    f for f in findings
    if f["severity"] not in ("OK", "INFO", "DEBUG") and f["id"] not in accepted
]
grade = next((f["finding"] for f in findings if f["id"] == "overall_grade"), None)
for f in findings:
    if f["id"] in ("overall_grade", "TLS1_2", "TLS1_3", "FS", "cert_keySize"):
        print(f"info  {f['id']}: {f['finding']}")
for f in bad:
    print(f"FALHA {f['severity']} {f['id']}: {f['finding'][:200]}")
if grade != "A+":
    print(f"FALHA nota global {grade!r} (exigido A+)")
    sys.exit(1)
if bad:
    sys.exit(1)
print(f"ok    testssl.sh: nota {grade}, {len(findings)} verificações, sem achados por rever")
PY
