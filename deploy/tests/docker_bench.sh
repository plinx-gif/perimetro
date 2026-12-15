#!/usr/bin/env bash
# docker-bench-security (CIS Docker Benchmark) às imagens e aos contentores do Perímetro,
# com a stack de laboratório em pé (ver lab_api_e2e.sh). Só as secções 4 (imagens) e 5
# (execução); a secção do anfitrião depende do servidor de cada instalação e está em
# docs/operacao.md. Falha com qualquer WARN que não esteja aceite em
# lab/docker-bench/accepted.tsv.
#   DOCKER_BENCH=/caminho/docker-bench-security bash tests/docker_bench.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BENCH="${DOCKER_BENCH:?indicar a pasta do docker-bench-security em DOCKER_BENCH}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

(cd "$BENCH" && ./docker-bench-security.sh -b -c container_images,container_runtime \
  -i deploy- -l "$out/bench.log") > "$out/bench.txt" 2>&1 || true

apparmor=0
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ] && apparmor=1
python3 -I - "$out/bench.log.json" lab/docker-bench/accepted.tsv "$apparmor" <<'PY'
import json
import sys

apparmor = sys.argv[3] == "1"
if not apparmor:
    # Sem AppArmor no anfitrião (ex.: contentor de desenvolvimento) o 5.2 não se aplica;
    # no CI (Ubuntu com AppArmor) a verificação é obrigatória.
    print("aviso AppArmor desligado neste anfitrião: verificação 5.2 ignorada")

report = json.load(open(sys.argv[1], encoding="utf-8"))
accepted: set[tuple[str, str]] = set()
for line in open(sys.argv[2], encoding="utf-8"):
    if line.strip() and not line.startswith("#"):
        check, container, _ = line.rstrip("\n").split("\t", 2)
        accepted.add((check, container))

checks = bad = 0
for section in report["tests"]:
    for result in section["results"]:
        checks += 1
        if result["result"] != "WARN":
            continue
        if (result["id"], "*") in accepted or (result["id"] == "5.2" and not apparmor):
            continue
        items = result.get("items") or [""]
        # Itens como "deploy-api-1:8000": compara só o nome do contentor.
        names = [str(i).split(":")[0] for i in items]
        left = [
            n
            for n in names
            if not n.startswith("deploy-lab-") and (result["id"], n) not in accepted
        ]
        for item in left:
            bad += 1
            print(f"FALHA {result['id']} {result['desc']}: {item}")
if checks < 30:
    print(f"FALHA só {checks} verificações (o docker-bench correu?)")
    sys.exit(1)
if bad:
    sys.exit(1)
print(f"ok    docker-bench-security: {checks} verificações, sem avisos por rever")
PY
