#!/usr/bin/env bash
# Verifica a assinatura sem chave das imagens de uma versão (ADR 0043).
#   COSIGN=/caminho/cosign bash deploy/release/verify_keyless.sh DIGESTS DIR_SBOM TAG [REPO]
# Aceita só um certificado do Fulcio emitido ao workflow release.yml DESTE repositório,
# corrido para a tag pedida (identidade exata, sem expressões regulares), e exige a
# entrada no Rekor (a verificação do registo de transparência nunca é desligada). O
# SBOM atestado tem de ser igual ao publicado na Release.
set -euo pipefail
DIGESTS="${1:?ficheiro de digests}"
SBOMS="${2:?pasta dos SBOM}"
TAG="${3:?tag, por exemplo v1.3.0}"
REPO="${4:-plinx-gif/perimetro}"
COSIGN="${COSIGN:-cosign}"

case "$TAG" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "FALHA: tag inválida: $TAG"; exit 2 ;; esac
case "$REPO" in */*) ;; *) echo "FALHA: repositório inválido: $REPO"; exit 2 ;; esac
IDENTITY="https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG"
ISSUER="https://token.actions.githubusercontent.com"
ID=(--certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER")

[ -s "$DIGESTS" ] || { echo "FALHA: lista de digests vazia"; exit 1; }
rc=0
while read -r name digest; do
  case "$digest" in *@sha256:*) ;; *) echo "FALHA $name: referência sem digest"; rc=1; continue ;; esac
  if ! "$COSIGN" verify "${ID[@]}" "$digest" >/dev/null 2>&1; then
    echo "FALHA $name: assinatura sem chave ($IDENTITY)"; rc=1; continue
  fi
  if ! "$COSIGN" verify-attestation "${ID[@]}" --type cyclonedx "$digest" 2>/dev/null \
      | python3 -I "$(dirname "$0")/attested_sbom.py" "$SBOMS/sbom-imagem-$name.cdx.json"; then
    echo "FALHA $name: SBOM atestado sem chave"; rc=1; continue
  fi
  echo "ok    $name: assinatura sem chave, Rekor e SBOM atestado ($digest)"
done < "$DIGESTS"
exit "$rc"
