#!/usr/bin/env bash
# Liga o Shannon (KeygraphHQ) ao laboratório do Perímetro com a rede fechada (docs/agentes/shannon.md).
#
#   sudo bash deploy/lab/shannon/shannon.sh rede       # depois de "pentest.sh up" e de "docker compose up -d" no clone do Shannon
#   sudo bash deploy/lab/shannon/shannon.sh verificar  # prova: lab acessível, Internet e anfitrião fechados
#   sudo bash deploy/lab/shannon/shannon.sh imagem     # imagem do worker que confia na CA do laboratório
#   sudo bash deploy/lab/shannon/shannon.sh limpar
#
# A rede "shannon-net" é criada pelo próprio Shannon. Este script:
# 1. liga o Caddy e o IdP do laboratório a essa rede, com os nomes reais
#    (perimetro.lab.invalid e idp.lab.invalid);
# 2. carrega a tabela nftables "perimetro_shannon": o que sai da bridge do Shannon só pode
#    ficar nela (Temporal e laboratório) ou ir à porta do Ollama no anfitrião. Internet,
#    IPv6 e o resto do anfitrião ficam fechados.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../../.. && pwd)"
NET=shannon-net
OLLAMA_PORT="${OLLAMA_PORT:-11434}"

# shellcheck source=deploy/lab/rede_lib.sh
source ../rede_lib.sh

bridge() {
  bridge_of "$NET" \
    || { echo "a rede $NET não existe: corre primeiro \"docker compose up -d\" no clone do Shannon" >&2; exit 1; }
}

case "${1:-}" in
  rede)
    br="$(bridge)"
    connect_alias "$NET" deploy-caddy-1 perimetro.lab.invalid
    connect_alias "$NET" deploy-lab-idp-1 idp.lab.invalid
    nft delete table inet perimetro_shannon 2>/dev/null || true
    nft -f - <<NFT
table inet perimetro_shannon {
  chain forward {
    type filter hook forward priority -1; policy accept;
    iifname "$br" oifname "$br" accept
    iifname "$br" counter log prefix "perimetro-shannon-saida " drop
  }
  chain input {
    type filter hook input priority -1; policy accept;
    iifname "$br" tcp dport $OLLAMA_PORT accept
    iifname "$br" ct state established,related accept
    iifname "$br" counter log prefix "perimetro-shannon-anfitriao " drop
  }
}
NFT
    ufw_clear perimetro-shannon
    ufw_allow_ollama "$br" "$OLLAMA_PORT" perimetro-shannon
    echo "rede fechada na bridge $br (só o laboratório e o Ollama em :$OLLAMA_PORT)"
    ;;
  verificar)
    bridge >/dev/null
    alvos=(perimetro.lab.invalid:443:aberto idp.lab.invalid:443:aberto
           1.1.1.1:443:fechado host.docker.internal:22:fechado)
    if [ "$(ollama_listening "$OLLAMA_PORT")" = 1 ]; then
      alvos+=("host.docker.internal:$OLLAMA_PORT:aberto")
    fi
    probe_from "$NET" "${alvos[@]}"
    echo "(gateway do Docker: $(docker_gateway); o Ollama tem de escutar em $(docker_gateway):$OLLAMA_PORT)"
    ;;
  imagem)
    docker image inspect shannon-worker >/dev/null 2>&1 \
      || { echo "falta a imagem shannon-worker: corre ./shannon build no clone do Shannon" >&2; exit 1; }
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp "$ROOT/secrets/lab/tls/ca.crt" "$tmp/lab-ca.crt"
    # Só a imagem saída do "./shannon build" passa a ser a original; a derivada tem a
    # etiqueta perimetro.lab-ca e correr isto de novo não a toma pela base.
    if [ -z "$(docker image inspect -f '{{index .Config.Labels "perimetro.lab-ca"}}' shannon-worker)" ]; then
      docker tag shannon-worker shannon-worker:original
    fi
    # O Dockerfile é gerado aqui e não guardado no repositório: a base é a imagem local
    # que o "./shannon build" acabou de construir (commit fixo do Shannon), sem digest de
    # registo para fixar. Não há pull de nenhum registo.
    cat > "$tmp/Dockerfile" <<'DOCKERFILE'
FROM shannon-worker:original
# A imagem original também acaba como root: o entrypoint do Shannon baixa para o
# utilizador "pentest" (su). Mudar aqui partia esse arranque.
# hadolint ignore=DL3002
USER 0
COPY lab-ca.crt /usr/local/share/ca-certificates/perimetro-lab.crt
# Sistema (curl, Python), Node e NSS do Chromium (o browser do Playwright não lê o
# armazém do sistema; usa a base NSS do utilizador). O Wolfi não guarda versões antigas
# dos pacotes, por isso não há versão para fixar no nss-tools.
# hadolint ignore=DL3018
RUN apk add --no-cache nss-tools \
 && cat /usr/local/share/ca-certificates/perimetro-lab.crt >> /etc/ssl/certs/ca-certificates.crt \
 && for home in /home/pentest /tmp; do \
      mkdir -p "$home/.pki/nssdb" \
      && certutil -d "sql:$home/.pki/nssdb" -N --empty-password \
      && certutil -d "sql:$home/.pki/nssdb" -A -t "C,," -n perimetro-lab \
           -i /usr/local/share/ca-certificates/perimetro-lab.crt; \
    done \
 && chown -R pentest:pentest /home/pentest/.pki /tmp/.pki
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/perimetro-lab.crt
LABEL perimetro.lab-ca="1"
DOCKERFILE
    docker build -q -t shannon-worker "$tmp"
    echo "shannon-worker passa a confiar na CA do laboratório (original em shannon-worker:original)"
    ;;
  limpar)
    nft delete table inet perimetro_shannon 2>/dev/null || true
    ufw_clear perimetro-shannon
    for c in deploy-caddy-1 deploy-lab-idp-1; do docker network disconnect "$NET" "$c" 2>/dev/null || true; done
    echo "rede do Shannon desligada do laboratório"
    ;;
  *)
    sed -n '2,8p' "$0" >&2
    exit 2
    ;;
esac
