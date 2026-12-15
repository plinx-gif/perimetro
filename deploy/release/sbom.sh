#!/usr/bin/env bash
# SBOM CycloneDX 1.6 das imagens de produção e do painel (passo 2.8).
#   bash deploy/release/sbom.sh DIR_SAIDA
# As imagens têm de estar construídas (perimetro/<nome>:dev). O Syft corre num
# contentor fixado por digest e lê cada imagem a partir de um "docker save", sem
# acesso ao socket do Docker. Depois, check_sbom.py confirma que os SBOM batem certo
# com os ficheiros de bloqueio (requirements/runtime.lock e web/package-lock.json).
set -euo pipefail
OUT="${1:?uso: sbom.sh DIR_SAIDA}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SYFT="anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
IMAGES=(app worker egress unbound postgres web)

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for name in "${IMAGES[@]}"; do
  docker save "perimetro/$name:dev" -o "$work/$name.tar"
  docker run --rm --network none -v "$work:/in:ro" -e SYFT_CHECK_FOR_APP_UPDATE=false "$SYFT" \
    scan "docker-archive:/in/$name.tar" -o cyclonedx-json@1.6 -q > "$OUT/sbom-imagem-$name.cdx.json"
  rm -f "$work/$name.tar"
  echo "sbom-imagem-$name.cdx.json"
done

# Painel: o bundle do browser não deixa rasto que o Syft reconheça; o SBOM vem do
# package-lock.json. As dependências de desenvolvimento ficam marcadas como "optional".
(cd "$ROOT/web" && npm sbom --sbom-format cyclonedx --package-lock-only) > "$OUT/sbom-painel.cdx.json"
echo "sbom-painel.cdx.json"

# Esquema CycloneDX oficial, com a ferramenta da própria CycloneDX (fixada por digest).
CDX="cyclonedx/cyclonedx-cli:0.33.1@sha256:252c2e26f468c25fea1e63ecde1bc3198ad6e9dbb57f5ed3236bddcb2281b3a7"
for f in "$OUT"/*.cdx.json; do
  version=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["specVersion"].replace(".", "_"))' "$f")
  docker run --rm --network none -v "$OUT:/in:ro" "$CDX" validate --input-file "/in/$(basename "$f")" \
    --input-format json --input-version "v$version" --fail-on-errors >/dev/null
done
echo "esquema CycloneDX válido em todos os SBOM"
