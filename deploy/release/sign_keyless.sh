#!/usr/bin/env bash
# Segunda assinatura das imagens já publicadas por sign.sh, sem chave (ADR 0043).
#   COSIGN=/caminho/cosign bash deploy/release/sign_keyless.sh DIGESTS DIR_SBOM
# Só corre no workflow de release: o certificado de curta duração do Fulcio é emitido
# para a identidade OIDC do próprio workflow (release.yml numa tag) e a assinatura e o
# atestado SBOM ficam no registo público de transparência (Rekor). Nada de segredos.
set -euo pipefail
DIGESTS="${1:?ficheiro de digests}"
SBOMS="${2:?pasta dos SBOM}"
COSIGN="${COSIGN:-cosign}"

[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || {
  echo "FALHA: sem token OIDC do GitHub Actions (permissions: id-token: write)"; exit 1; }
[ -s "$DIGESTS" ] || { echo "FALHA: lista de digests vazia"; exit 1; }
while read -r name digest; do
  case "$digest" in *@sha256:*) ;; *) echo "FALHA $name: referência sem digest"; exit 1 ;; esac
  "$COSIGN" sign --yes "$digest" >/dev/null
  "$COSIGN" attest --yes --type cyclonedx \
    --predicate "$SBOMS/sbom-imagem-$name.cdx.json" "$digest" >/dev/null
  echo "assinada sem chave: $digest"
done < "$DIGESTS"
