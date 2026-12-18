#!/usr/bin/env bash
# Instalação rápida do Perímetro num servidor Linux com Docker (ADR 0044).
#
#   sudo deploy/scripts/instalar.sh --site perimetro.empresa.pt --email ti@empresa.pt
#
# Objetivo: menos de 30 minutos do servidor vazio ao primeiro relatório. Faz, por ordem:
#   1. verifica o anfitrião (root, Docker com Compose v2, nftables, portas 80 e 443);
#   2. pré-requisitos de rede e segredos (um por serviço, ADR 0006 e 0008);
#   3. IdP incluído: Keycloak em https://<site>/idp/ com OTP obrigatório (por omissão),
#      ou um IdP OIDC que já tenha (--idp-externo, ver docs/idp.md);
#   4. constrói as imagens, arranca tudo e espera que fique saudável;
#   5. cria a organização e o primeiro administrador.
# No fim, o painel abre o assistente de primeiro scan.
#
# Modo simples da KEK: fica num ficheiro (secrets/kek.b64, só o processador o lê). Quem
# copiar o disco do servidor leva a KEK e a BD juntas. Para separar as duas, passe depois
# para um KMS (docs/operacao.md, "KEK num KMS"), sem reescrever provas.
#
# Pode ser corrido outra vez: não reescreve segredos nem cria a organização duas vezes.
set -euo pipefail

usage() {
  cat <<'EOF'
uso: sudo deploy/scripts/instalar.sh --site NOME --email EMAIL [opções]

  --site NOME          nome público do painel (o DNS tem de apontar para este servidor)
  --email EMAIL        contacto ACME (Let's Encrypt) e utilizador do 1.º administrador
  --organizacao NOME   nome da organização (por omissão: o domínio do site)
  --idp-externo        usar um IdP OIDC próprio; exige --issuer e --admin-sub
  --issuer URL         emissor OIDC do IdP externo (https)
  --admin-sub SUB      "sub" do 1.º administrador no IdP externo
  --sem-build          usar imagens já construídas
EOF
  exit 2
}

SITE="" EMAIL="" ORG="" IDP_EXTERNO=0 ISSUER="" ADMIN_SUB="" BUILD=1
while [ $# -gt 0 ]; do
  case "$1" in
    --site) SITE="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --organizacao) ORG="${2:-}"; shift 2 ;;
    --idp-externo) IDP_EXTERNO=1; shift ;;
    --issuer) ISSUER="${2:-}"; shift 2 ;;
    --admin-sub) ADMIN_SUB="${2:-}"; shift 2 ;;
    --sem-build) BUILD=0; shift ;;
    -h|--help) usage ;;
    *) echo "opção desconhecida: $1" >&2; usage ;;
  esac
done

[ -n "$SITE" ] && [ -n "$EMAIL" ] || usage
SITE="$(printf '%s' "$SITE" | tr 'A-Z' 'a-z')"
[[ "$SITE" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo "site inválido: $SITE" >&2; exit 2; }
[[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || { echo "email inválido" >&2; exit 2; }
if [ "$IDP_EXTERNO" = 1 ]; then
  [[ "$ISSUER" == https://* ]] && [ -n "$ADMIN_SUB" ] || { echo "--idp-externo exige --issuer https://... e --admin-sub" >&2; exit 2; }
fi
ORG="${ORG:-$SITE}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEPLOY="$ROOT/deploy"
SECRETS="$ROOT/secrets"
INICIO=$SECONDS
passo() { printf '\n[%3d min %02d s] %s\n' $(((SECONDS - INICIO) / 60)) $(((SECONDS - INICIO) % 60)) "$*"; }
falha() { echo "FALHA: $*" >&2; exit 1; }

passo "1/5 verificar o anfitrião"
[ "$(id -u)" = 0 ] || falha "corra com sudo (nftables, br_netfilter e dono dos segredos)"
command -v docker >/dev/null || falha "Docker não instalado (https://docs.docker.com/engine/install/)"
docker compose version >/dev/null 2>&1 || falha "falta o plugin Docker Compose v2"
command -v nft >/dev/null || falha "falta o nftables (apt install nftables)"
if ! python3 -c 'import cryptography' 2>/dev/null; then
  if command -v apt-get >/dev/null; then
    apt-get install -y -q python3-cryptography >/dev/null
  else
    falha "falta o módulo Python cryptography (pacote python3-cryptography)"
  fi
fi
if [ ! -f "$SECRETS/idp/.instalado" ] && command -v ss >/dev/null \
   && ss -Hltn '( sport = :80 or sport = :443 )' | grep -q .; then
  falha "as portas 80 ou 443 já estão ocupadas neste servidor"
fi
if command -v getent >/dev/null && ! getent ahosts "$SITE" >/dev/null; then
  echo "aviso: $SITE ainda não resolve; o certificado só sai quando o DNS apontar para aqui"
fi

passo "2/5 rede da zona de scan e segredos"
bash "$DEPLOY/scripts/host_prereqs.sh"
python3 "$DEPLOY/scripts/init_secrets.py" "$SECRETS"
nft -f "$DEPLOY/nftables/scan-egress.nft"

passo "3/5 identidade (OIDC com MFA)"
ENV_FILE="$DEPLOY/.env"
{
  echo "# Gerado por instalar.sh. O docker compose lê este ficheiro em deploy/."
  echo "PERIMETRO_SITE=$SITE"
  echo "PERIMETRO_PUBLIC_ORIGIN=https://$SITE"
  echo "PERIMETRO_ACME_EMAIL=$EMAIL"
  if [ "$IDP_EXTERNO" = 1 ]; then
    echo "COMPOSE_FILE=compose.yaml"
    echo "PERIMETRO_OIDC_ISSUER=$ISSUER"
    echo "PERIMETRO_OIDC_JWKS_URL=${PERIMETRO_OIDC_JWKS_URL:-$ISSUER/protocol/openid-connect/certs}"
  else
    echo "COMPOSE_FILE=compose.yaml:compose.idp.yaml"
    echo "PERIMETRO_OIDC_ISSUER=https://$SITE/idp/realms/perimetro"
  fi
} > "$ENV_FILE"
chmod 0644 "$ENV_FILE"
if [ "$IDP_EXTERNO" = 1 ]; then
  ISSUER_ATIVO="$ISSUER"
  echo "IdP externo: substitua secrets/oidc_client_secret.txt pelo segredo do cliente (docs/idp.md)"
else
  python3 "$DEPLOY/scripts/idp_realm.py" "$SECRETS" "$SITE" "$EMAIL"
  ISSUER_ATIVO="https://$SITE/idp/realms/perimetro"
  ADMIN_SUB="$(cat "$SECRETS/idp/admin_id.txt")"
fi

cd "$DEPLOY"
if [ "$BUILD" = 1 ]; then
  passo "4/5 construir as imagens (a parte mais demorada)"
  docker compose build -q
fi
passo "4/5 arrancar e esperar pelos serviços"
docker compose up -d --wait --wait-timeout 900
# O realm já foi importado: o ficheiro com a palavra-passe temporária deixa de ser preciso.
rm -f "$SECRETS/idp/realm-perimetro.json"

passo "5/5 organização e primeiro administrador"
if [ ! -f "$SECRETS/idp/.instalado" ]; then
  mkdir -p "$SECRETS/idp"
  docker compose run --rm --no-deps -T --entrypoint python processor \
    -I -m perimetro.db.cli create-org "$ORG" "$ISSUER_ATIVO" "$ADMIN_SUB" \
    | tail -n 1 | tr -d '\r' > "$SECRETS/idp/org_id.txt"
  grep -Eq '^[0-9a-f-]{36}$' "$SECRETS/idp/org_id.txt" || falha "a organização não foi criada"
  touch "$SECRETS/idp/.instalado"
fi

passo "pronto"
echo "Painel: https://$SITE/"
if [ "$IDP_EXTERNO" = 0 ] && [ -f "$SECRETS/idp/admin_temp.txt" ]; then
  echo "Utilizador: $EMAIL"
  echo "Palavra-passe temporária (mostrada só agora): $(cat "$SECRETS/idp/admin_temp.txt")"
  echo "No 1.º login: nova palavra-passe e uma app de autenticação (OTP)."
  rm -f "$SECRETS/idp/admin_temp.txt"
fi
echo "O assistente do painel guia o 1.º scan: domínio, registo TXT, scan e relatório."
if [ "$IDP_EXTERNO" = 0 ]; then
  echo "Mais pessoas: sudo deploy/scripts/novo_utilizador.sh EMAIL viewer|analyst|admin"
fi
