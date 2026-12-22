#!/usr/bin/env bash
# Liga o ARTEX (BaaRai/ARTEX v0.7.1) ao laboratório do Perímetro com a rede fechada (docs/agentes/artex.md).
#
#   sudo bash deploy/lab/artex/artex.sh imagem     # imagens do ARTEX passam a confiar na CA do lab
#   sudo bash deploy/lab/artex/artex.sh rede       # depois de "docker compose up --no-start" no clone do ARTEX
#   sudo bash deploy/lab/artex/artex.sh verificar  # prova: lab acessível, Internet e anfitrião fechados
#   sudo bash deploy/lab/artex/artex.sh limpar
#
# O ARTEX usa duas redes que chegam a algum lado:
# - a rede do painel ("artex_default"): o painel fala com o modelo (Ollama no anfitrião);
# - a "egress-net": só os proxies de saída de cada tarefa, que filtram pelo âmbito da tarefa.
# Os workers ficam em redes "artex-task-*" com internal=true e só saem pelo proxy.
# Este script liga o Caddy e o IdP do laboratório às duas redes, com os nomes reais, e
# carrega a tabela nftables "perimetro_artex": o que sai dessas bridges só pode ficar nelas
# ou, a partir do painel, ir à porta do Ollama (neste anfitrião ou em OLLAMA_ADDR). Internet, IPv6 e o resto do anfitrião ficam
# fechados, mesmo que o filtro de âmbito do ARTEX falhe.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../../.. && pwd)"
EGRESS_NET="${ARTEX_EGRESS_NET:-egress-net}"
PANEL_NET="${ARTEX_PANEL_NET:-artex_default}"
OLLAMA_PORT="${OLLAMA_PORT:-11434}"
# Ollama noutra máquina (por exemplo, o PC físico pela rede host-only do VMware). Vazio:
# Ollama neste anfitrião, no gateway do Docker.
OLLAMA_ADDR="${OLLAMA_ADDR:-}"
if [ -n "$OLLAMA_ADDR" ] && ! [[ "$OLLAMA_ADDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  echo "OLLAMA_ADDR tem de ser um IPv4 (por exemplo 192.168.56.1)" >&2
  exit 2
fi
[[ "$OLLAMA_PORT" =~ ^[0-9]{1,5}$ ]] || { echo "OLLAMA_PORT inválida" >&2; exit 2; }
TAG=perimetro-artex
# Sub-rede fixa para a egress-net (o Perímetro usa 172.31.249–254; esta fica livre) com os
# IP do laboratório fixos, para o âmbito a pôr no ARTEX ser sempre o mesmo.
EGRESS_SUBNET="${ARTEX_EGRESS_SUBNET:-172.31.240.0/24}"
# contentor:alias:ip-na-egress-net
LAB=(deploy-caddy-1:perimetro.lab.invalid:172.31.240.2 deploy-lab-idp-1:idp.lab.invalid:172.31.240.3)

# shellcheck source=deploy/lab/rede_lib.sh
source ../rede_lib.sh

# A rede do painel nasce com "docker compose up --no-start". A egress-net não: nenhum
# serviço de arranque a usa, por isso o compose não a cria — só o runner do ARTEX a cria
# quando corre a 1.ª tarefa. Criamo-la já aqui, para a fechar antes de o ARTEX arrancar;
# o runner reutiliza-a (não é internal, não há conflito).
ensure_nets() {
  bridge_of "$PANEL_NET" >/dev/null \
    || { echo "a rede $PANEL_NET não existe: corre primeiro \"docker compose up --no-start\" no clone do ARTEX" >&2; exit 1; }
  bridge_of "$EGRESS_NET" >/dev/null 2>&1 \
    || { docker network create --driver bridge --subnet "$EGRESS_SUBNET" "$EGRESS_NET" >/dev/null \
         && echo "rede $EGRESS_NET criada ($EGRESS_SUBNET)" >&2; }
}

case "${1:-}" in
  rede)
    ensure_nets
    panel="$(bridge_of "$PANEL_NET")"
    egress="$(bridge_of "$EGRESS_NET")"
    for item in "${LAB[@]}"; do
      IFS=: read -r cont alias eip <<<"$item"
      connect_alias "$PANEL_NET" "$cont" "$alias"          # painel: IP dinâmico
      connect_fixed "$EGRESS_NET" "$cont" "$alias" "$eip"  # saída: IP fixo (âmbito estável)
    done
    nft delete table inet perimetro_artex 2>/dev/null || true
    nft -f - <<NFT
table inet perimetro_artex {
  chain forward {
    type filter hook forward priority -1; policy accept;
    iifname "$panel" oifname "$panel" accept
    iifname "$egress" oifname "$egress" accept
    $( [ -n "$OLLAMA_ADDR" ] && echo "iifname \"$panel\" ip daddr $OLLAMA_ADDR tcp dport $OLLAMA_PORT accept" )
    iifname { "$panel", "$egress" } counter log prefix "perimetro-artex-saida " drop
  }
  chain input {
    type filter hook input priority -1; policy accept;
    iifname "$panel" tcp dport $OLLAMA_PORT accept
    iifname { "$panel", "$egress" } ct state established,related accept
    iifname { "$panel", "$egress" } counter log prefix "perimetro-artex-anfitriao " drop
  }
}
NFT
    ufw_clear "$TAG"
    if [ -z "$OLLAMA_ADDR" ]; then
      ufw_allow_ollama "$panel" "$OLLAMA_PORT" "$TAG"
      echo "Ollama: $(docker_gateway):$OLLAMA_PORT neste anfitrião"
    else
      ufw_route_ollama "$panel" "$OLLAMA_ADDR" "$OLLAMA_PORT" "$TAG"
      echo "Ollama: $OLLAMA_ADDR:$OLLAMA_PORT, só a partir da rede do painel"
    fi
    echo "rede fechada nas bridges $panel (painel) e $egress (saída das tarefas)"
    echo
    echo "Âmbito a pôr na tarefa do ARTEX (tipo : valor):"
    for item in "${LAB[@]}"; do IFS=: read -r _ alias _ <<<"$item"; echo "  subdomain : $alias"; done
    for item in "${LAB[@]}"; do IFS=: read -r _ _ eip <<<"$item"; echo "  cidr      : $eip/32"; done
    echo "(IP fixos na $EGRESS_SUBNET; o proxy do ARTEX recusa IP privados fora desta lista)"
    ;;
  verificar)
    bridge_of "$PANEL_NET" >/dev/null \
      || { echo "a rede $PANEL_NET não existe: corre primeiro \"docker compose up --no-start\" e depois \"rede\"" >&2; exit 1; }
    bridge_of "$EGRESS_NET" >/dev/null 2>&1 \
      || { echo "a rede $EGRESS_NET não existe: corre primeiro \"$0 rede\"" >&2; exit 1; }
    rc=0
    painel=(perimetro.lab.invalid:443:aberto idp.lab.invalid:443:aberto
            1.1.1.1:443:fechado host.docker.internal:22:fechado)
    saida=(perimetro.lab.invalid:443:aberto idp.lab.invalid:443:aberto
           1.1.1.1:443:fechado host.docker.internal:22:fechado)
    if [ -n "$OLLAMA_ADDR" ]; then
      # Do PC do modelo só a porta do Ollama; o resto (SMB, RDP...) fica fechado.
      painel+=("$OLLAMA_ADDR:$OLLAMA_PORT:aberto" "$OLLAMA_ADDR:445:fechado")
      saida+=("$OLLAMA_ADDR:$OLLAMA_PORT:fechado")
    else
      if [ "$(ollama_listening "$OLLAMA_PORT")" = 1 ]; then
        painel+=("host.docker.internal:$OLLAMA_PORT:aberto")
      fi
      saida+=("host.docker.internal:$OLLAMA_PORT:fechado")
    fi
    probe_from "$PANEL_NET" "${painel[@]}" || rc=1
    probe_from "$EGRESS_NET" "${saida[@]}" || rc=1
    # Os workers só podem estar em redes internas (sem saída direta).
    while read -r net; do
      [ -n "$net" ] || continue
      if [ "$(docker network inspect -f '{{.Internal}}' "$net")" = true ]; then
        echo "ok    [$net] internal=true"
      else
        echo "FALHA [$net] não é internal: um worker teria saída direta"; rc=1
      fi
    done <<<"$(docker network ls --format '{{.Name}}' --filter name=artex-task-)"
    if [ -z "$OLLAMA_ADDR" ]; then
      echo "(gateway do Docker: $(docker_gateway); o Ollama tem de escutar em $(docker_gateway):$OLLAMA_PORT)"
    fi
    exit "$rc"
    ;;
  imagem)
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp "$ROOT/secrets/lab/tls/ca.crt" "$tmp/lab-ca.crt"
    for img in artex:local artex-worker:local; do
      docker image inspect "$img" >/dev/null 2>&1 \
        || { echo "falta a imagem $img: constrói primeiro as imagens no clone do ARTEX" >&2; exit 1; }
      repo="${img%%:*}"
      # Só a imagem construída pelo ARTEX passa a ser a base (repo:sem-ca); a derivada tem
      # a etiqueta perimetro.lab-ca e correr isto de novo não a toma pela base.
      if [ -z "$(docker image inspect -f '{{index .Config.Labels "perimetro.lab-ca"}}' "$img")" ]; then
        docker tag "$img" "$repo:sem-ca"
      fi
      user="$(docker image inspect -f '{{.Config.User}}' "$repo:sem-ca")"
      # Gerado aqui e não guardado no repositório: a base é a imagem local acabada de
      # construir a partir da tag fixa do ARTEX, sem digest de registo para fixar.
      {
        echo "FROM $repo:sem-ca"
        # A imagem do painel já corre como root (o Dockerfile do ARTEX não tem USER);
        # a do worker corre como 10001 e volta a ele no fim.
        if [ -n "$user" ]; then echo "USER 0"; fi
        echo "COPY lab-ca.crt /usr/local/share/ca-certificates/perimetro-lab.crt"
        echo "RUN update-ca-certificates"
        if [ "$repo" = artex ]; then
          # O painel traz Chromium/Playwright, que não lê o armazém do sistema: usa a base
          # NSS do utilizador (root, HOME=/root). O nss-tools vem do repositório Debian.
          echo "# hadolint ignore=DL3008"
          echo "RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools \\"
          echo " && rm -rf /var/lib/apt/lists/* && mkdir -p /root/.pki/nssdb \\"
          echo " && certutil -d sql:/root/.pki/nssdb -N --empty-password \\"
          echo " && certutil -d sql:/root/.pki/nssdb -A -t C,, -n perimetro-lab -i /usr/local/share/ca-certificates/perimetro-lab.crt"
        fi
        if [ -n "$user" ]; then echo "USER $user"; fi
        echo "ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \\"
        echo "    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \\"
        echo "    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \\"
        echo "    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/perimetro-lab.crt"
        echo 'LABEL perimetro.lab-ca="1"'
      } > "$tmp/Dockerfile"
      docker build -q -t "$img" "$tmp" >/dev/null
      echo "$img passa a confiar na CA do laboratório (original em $repo:sem-ca)"
    done
    ;;
  limpar)
    nft delete table inet perimetro_artex 2>/dev/null || true
    ufw_clear "$TAG"
    for net in "$PANEL_NET" "$EGRESS_NET"; do
      for item in "${LAB[@]}"; do docker network disconnect "$net" "${item%%:*}" 2>/dev/null || true; done
    done
    # A egress-net foi criada por este script (com sub-rede fixa): remove-a para o próximo
    # arranque ser limpo. Falha de propósito se ainda houver algo ligado (ignorada).
    docker network rm "$EGRESS_NET" >/dev/null 2>&1 || true
    echo "redes do ARTEX desligadas do laboratório"
    ;;
  *)
    sed -n '2,7p' "$0" >&2
    exit 2
    ;;
esac
