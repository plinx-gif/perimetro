#!/usr/bin/env bash
# Depois de atualizar para a v1.5.1 uma instalação com o IdP incluído (ADR 0044) feita com
# uma versão anterior: dá ao cliente de gestão de contas o âmbito que o Keycloak 26.8.2+
# exige. Sem isto o login continua a funcionar, mas novo_utilizador.sh responde 401.
#
#   sudo deploy/scripts/atualizar_idp.sh
#
# Demora cerca de um minuto, não reinicia nada e pode correr mais do que uma vez.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "corra com sudo (fala com o Docker e lê os segredos)" >&2; exit 1; }
cd "$(dirname "$0")/.."
docker compose exec -T idp /opt/perimetro/ambito_admin.sh
