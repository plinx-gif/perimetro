#!/usr/bin/env bash
# Verifica as imagens publicadas por sign.sh (passo 2.8).
#   COSIGN=/caminho/cosign bash deploy/release/verify.sh CHAVE_PUBLICA DIGESTS DIR_SBOM
# Para cada imagem: assinatura válida com a chave pública e atestado CycloneDX válido
# cujo conteúdo é igual ao SBOM publicado com a versão.
set -euo pipefail
PUB="${1:?chave pública}"
DIGESTS="${2:?ficheiro de digests}"
SBOMS="${3:?pasta dos SBOM}"
COSIGN="${COSIGN:-cosign}"

[ -s "$DIGESTS" ] || { echo "FALHA: lista de digests vazia"; exit 1; }
rc=0
while read -r name digest; do
  case "$digest" in *@sha256:*) ;; *) echo "FALHA $name: referência sem digest"; rc=1; continue ;; esac
  if ! "$COSIGN" verify --key "$PUB" --insecure-ignore-tlog=true "$digest" >/dev/null 2>&1; then
    echo "FALHA $name: assinatura"; rc=1; continue
  fi
  if ! "$COSIGN" verify-attestation --key "$PUB" --insecure-ignore-tlog=true --type cyclonedx \
      "$digest" 2>/dev/null \
      | python3 -I "$(dirname "$0")/attested_sbom.py" "$SBOMS/sbom-imagem-$name.cdx.json"; then
    echo "FALHA $name: SBOM atestado"; rc=1; continue
  fi
  echo "ok    $name: assinatura e SBOM atestado ($digest)"
done < "$DIGESTS"
exit "$rc"
