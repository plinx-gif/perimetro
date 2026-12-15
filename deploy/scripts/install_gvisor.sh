#!/usr/bin/env bash
# Instala o gVisor (runsc) numa versão fixa e regista-o no Docker como runtime "runsc".
#
#   sudo bash deploy/scripts/install_gvisor.sh
#
# O arquivo é verificado por SHA-512 antes de qualquer ficheiro ser instalado. Não usa
# "runsc install", porque esse comando descarrega binários auxiliares sem verificação.
# Só acrescenta o runtime ao /etc/docker/daemon.json (o resto fica como estava) e
# reinicia o Docker: os contentores em execução param.
set -euo pipefail

VERSION=20261130.0
SHA512=8f8f9763dc3dc7df0962ad1cd694d06542154f9b56bfc5d385d94efb698a55e5bef9835841840f173725c3a8f029c33d786f6902225dbd05edeb5984fa2c2a55
URL="https://storage.googleapis.com/gvisor/releases/release/${VERSION}/x86_64/gvisor.tar.bz2"
PREFIX=/usr/local/bin

[ "$(uname -m)" = x86_64 ] || { echo "só x86_64 está fixado" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "precisa de root" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 -o "$work/gvisor.tar.bz2" "$URL"
echo "${SHA512}  $work/gvisor.tar.bz2" | sha512sum -c - >/dev/null
mkdir "$work/x"
tar -xjf "$work/gvisor.tar.bz2" -C "$work/x" --no-same-owner
install -m 0755 "$work/x/runsc" "$PREFIX/runsc"
install -d -m 0755 "$PREFIX/gvisor-bin"
install -m 0755 "$work"/x/gvisor-bin/* "$PREFIX/gvisor-bin/"
# Sem pipe para o head: com pipefail, o SIGPIPE do runsc fazia falhar o script (rc 141).
version="$("$PREFIX/runsc" --version)"
echo "${version%%$'\n'*}"

# Junta o runtime à configuração existente do Docker, sem apagar outras opções.
conf=/etc/docker/daemon.json
mkdir -p /etc/docker
python3 -I - "$conf" "$PREFIX/runsc" <<'PY'
import json, os, sys
path, runsc = sys.argv[1], sys.argv[2]
data = json.load(open(path)) if os.path.exists(path) and os.path.getsize(path) else {}
data.setdefault("runtimes", {})["runsc"] = {"path": runsc}
tmp = path + ".tmp"
with open(tmp, "w") as fh:
    json.dump(data, fh, indent=2)
os.replace(tmp, path)
PY

if command -v systemctl >/dev/null && systemctl is-active --quiet docker 2>/dev/null; then
  systemctl restart docker
else
  echo "reiniciar o Docker para carregar o runtime runsc"
fi
for _ in $(seq 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
runtimes="$(docker info --format '{{range $k, $v := .Runtimes}}{{$k}} {{end}}')"
grep -qw runsc <<<"$runtimes" || { echo "o Docker não carregou o runtime runsc" >&2; exit 1; }
echo "runsc registado no Docker"
