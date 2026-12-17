#!/usr/bin/env bash
# Publica as imagens num registo, assina-as e anexa o SBOM de cada uma (passo 2.8).
#   COSIGN=/caminho/cosign COSIGN_PASSWORD=... bash deploy/release/sign.sh \
#       CHAVE_PRIVADA PREFIXO TAG DIR_SBOM SAIDA_DIGESTS
# PREFIXO: por exemplo ghcr.io/plinx-gif/perimetro (fica PREFIXO-app:TAG).
# A assinatura é feita com chave própria e sem registo de transparência público
# (signing-config vazio): continua a servir quem verifica offline com cosign.pub. A
# assinatura que vai para o Rekor é a sem chave, de sign_keyless.sh (ADR 0043).
# Assina-se sempre o digest, nunca a tag.
set -euo pipefail
KEY="${1:?chave privada}"
PREFIX="${2:?prefixo do registo}"
TAG="${3:?tag}"
SBOMS="${4:?pasta dos SBOM}"
OUT="${5:?ficheiro de saída com os digests}"
COSIGN="${COSIGN:-cosign}"
IMAGES=(app worker egress unbound postgres web)

config="$(mktemp)"
trap 'rm -f "$config"' EXIT
"$COSIGN" signing-config create --out "$config" >/dev/null

: > "$OUT"
for name in "${IMAGES[@]}"; do
  ref="$PREFIX-$name:$TAG"
  docker tag "perimetro/$name:dev" "$ref"
  docker push -q "$ref" >/dev/null
  digest="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" \
    | grep -F "$PREFIX-$name@" | head -1)"
  [ -n "$digest" ] || { echo "FALHA: sem digest para $ref"; exit 1; }
  "$COSIGN" sign --yes --key "$KEY" --signing-config "$config" "$digest" >/dev/null 2>&1
  "$COSIGN" attest --yes --key "$KEY" --signing-config "$config" --type cyclonedx \
    --predicate "$SBOMS/sbom-imagem-$name.cdx.json" "$digest" >/dev/null 2>&1
  echo "$name $digest" >> "$OUT"
  echo "assinada: $digest"
done
