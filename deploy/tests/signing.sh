#!/usr/bin/env bash
# Teste da cadeia de assinatura da versão, sem segredos (passo 2.8).
# Registo local efémero, chave descartável gerada aqui, as imagens reais e os SBOM reais.
#   COSIGN=/caminho/cosign bash deploy/tests/signing.sh DIR_SBOM
# Prova que: (1) sign.sh + verify.sh passam; (2) outra chave é recusada; (3) uma imagem
# não assinada é recusada; (4) um SBOM diferente do atestado é recusado; (5) a chave
# pública do repositório é uma chave cosign válida; (6) a verificação sem chave recusa
# imagens só assinadas com chave e tags mal formadas (ADR 0043).
set -euo pipefail
SBOMS="$(cd "${1:?pasta dos SBOM}" && pwd)"
HERE="$(cd "$(dirname "$0")/../release" && pwd)"
COSIGN="${COSIGN:-cosign}"
export COSIGN
REGISTRY="registry:3@sha256:478f5cb50b0be69cec368703677c25cfc92f69b47dc35ad0d79f797f461f00d2"
PREFIX="127.0.0.1:5999/perimetro"

work="$(mktemp -d)"
cleanup() { docker rm -f perimetro-test-registry >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
docker run -d --rm --name perimetro-test-registry -p 127.0.0.1:5999:5000 "$REGISTRY" >/dev/null
for _ in $(seq 30); do curl -sf http://127.0.0.1:5999/v2/ >/dev/null && break; sleep 1; done

COSIGN_PASSWORD="$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))')"
export COSIGN_PASSWORD
(cd "$work" && "$COSIGN" generate-key-pair --output-key-prefix teste >/dev/null 2>&1 \
  && "$COSIGN" generate-key-pair --output-key-prefix outra >/dev/null 2>&1)

fail=0
bash "$HERE/sign.sh" "$work/teste.key" "$PREFIX" teste "$SBOMS" "$work/digests.txt"
bash "$HERE/verify.sh" "$work/teste.pub" "$work/digests.txt" "$SBOMS" || fail=1

if bash "$HERE/verify.sh" "$work/outra.pub" "$work/digests.txt" "$SBOMS" >/dev/null 2>&1; then
  echo "FALHA: assinatura aceite com outra chave"; fail=1
else echo "ok    outra chave recusada"; fi

docker tag perimetro/egress:dev "$PREFIX-intrusa:teste"
docker push -q "$PREFIX-intrusa:teste" >/dev/null
intrusa="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$PREFIX-intrusa:teste" \
  | grep -F "$PREFIX-intrusa@" | head -1)"
echo "egress $intrusa" > "$work/intrusa.txt"
if bash "$HERE/verify.sh" "$work/teste.pub" "$work/intrusa.txt" "$SBOMS" >/dev/null 2>&1; then
  echo "FALHA: imagem não assinada aceite"; fail=1
else echo "ok    imagem não assinada recusada"; fi

mkdir -p "$work/alterado"
cp "$SBOMS"/*.json "$work/alterado/"
python3 -I - "$work/alterado/sbom-imagem-app.cdx.json" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path))
data["components"] = data["components"][1:]
json.dump(data, open(path, "w"))
PY
if bash "$HERE/verify.sh" "$work/teste.pub" "$work/digests.txt" "$work/alterado" >/dev/null 2>&1; then
  echo "FALHA: SBOM diferente do atestado aceite"; fail=1
else echo "ok    SBOM diferente do atestado recusado"; fi

# A assinatura sem chave só pode ser feita pelo workflow de release (token OIDC da tag);
# aqui prova-se o lado da recusa: uma imagem só com assinatura de chave não passa.
if bash "$HERE/verify_keyless.sh" "$work/digests.txt" "$SBOMS" v0.0.0 >/dev/null 2>&1; then
  echo "FALHA: assinatura com chave aceite como sem chave"; fail=1
else echo "ok    verificação sem chave recusa imagem só com chave"; fi
if bash "$HERE/verify_keyless.sh" "$work/digests.txt" "$SBOMS" 'main' >/dev/null 2>&1; then
  echo "FALHA: tag mal formada aceite"; fail=1
else echo "ok    verificação sem chave recusa tag mal formada"; fi
if env -u ACTIONS_ID_TOKEN_REQUEST_URL bash "$HERE/sign_keyless.sh" "$work/digests.txt" "$SBOMS" \
    >/dev/null 2>&1; then
  echo "FALHA: assinatura sem chave tentada sem token OIDC"; fail=1
else echo "ok    assinatura sem chave exige o token OIDC do workflow"; fi

if python3 -I - "$HERE/cosign.pub" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_public_key
key = load_pem_public_key(open(sys.argv[1], "rb").read())
sys.exit(0 if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1" else 1)
PY
then echo "ok    chave pública do repositório (ECDSA P-256)"
else echo "FALHA: deploy/release/cosign.pub inválida"; fail=1; fi
exit "$fail"
