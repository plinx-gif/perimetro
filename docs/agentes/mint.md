# Linux Mint limpo para testar o Perímetro com o Shannon e o ARTEX

Passo a passo para preparar um Linux Mint acabado de instalar e correr o laboratório do
Perímetro e o Shannon sem expor nada à rede e sem o código sair da máquina. Depois deste
guia segue-se o `docs/agentes/shannon.md`.

Testado com Linux Mint 22.x (base Ubuntu 24.04 "noble"), x86_64, GPU NVIDIA.

## Regras que valem para todo o guia

- Máquina dedicada a testes. Nada de contas pessoais, gestores de palavras-passe ou
  outros projetos nela.
- Nada fica à escuta fora do computador: o laboratório só usa 127.0.0.1 e 127.0.0.2 e o
  Ollama só o endereço interno do Docker (172.17.0.1). A firewall recusa todas as ligações
  que entram.
- O repositório continua privado. O acesso a partir desta máquina é uma chave SSH só de
  leitura, só para este repositório, que se apaga no fim.
- O Shannon lê uma cópia limpa do código, sem a pasta `secrets/`. Os relatórios dele
  ficam nesta máquina: não se fazem commits nem se enviam para lado nenhum. Quando
  precisarmos de analisar um achado, partilha só o pedido e a resposta de prova.
- Nunca colar tokens do GitHub ou outras credenciais em sites, chats ou ficheiros do
  repositório.

## 0. Ponto de restauro

Antes de tudo, cria um snapshot no Timeshift (menu > Timeshift > Criar). Se alguma coisa
correr mal, voltas a este ponto sem reinstalar.

```sh
sudo apt update && sudo apt full-upgrade -y
sudo reboot
```

## 1. Firewall

```sh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw enable
sudo ufw status verbose          # Status: active, deny (incoming)
```

Não abras portas. O `shannon.sh rede` acrescenta sozinho a única exceção que é precisa
(o contentor do Shannon a falar com o Ollama, só pela bridge dele) e o `shannon.sh limpar`
retira-a.

Nota: o Docker publica portas por fora do ufw. Por isso todas as portas do laboratório
estão presas a 127.0.0.1/127.0.0.2 nos ficheiros Compose, e o passo 8 confirma-o.

## 2. Driver NVIDIA

Menu > Gestor de Controladores > escolher o driver `nvidia-driver-XXX` recomendado >
Aplicar > reiniciar.

```sh
nvidia-smi                       # tem de mostrar a GPU e os 8 GB
```

## 3. Docker Engine (repositório oficial)

O Mint não é reconhecido pelo script do Docker; usa-se o nome de código Ubuntu que está
em `/etc/os-release`. Não instales o `docker.io` dos repositórios do Mint.

```sh
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $UBUNTU_CODENAME stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo docker run --rm hello-world
```

O CLI do Shannon chama o `docker` com o teu utilizador, por isso precisas do grupo
`docker`. Atenção: quem está nesse grupo é, na prática, root. Numa máquina dedicada a
testes é aceitável; noutra não.

```sh
sudo usermod -aG docker "$USER"
newgrp docker                    # ativa o grupo neste terminal
docker ps                        # sem "permission denied"
```

O `newgrp` só vale para esse terminal. Nos outros, termina a sessão do Mint e volta a
entrar (ou reinicia) para o grupo ficar ativo em todo o lado.

## 4. Ferramentas de base

```sh
sudo apt install -y git nftables iproute2 python3-venv python3-pip openssh-client
```

## 5. Node.js 22 e pnpm (para construir o Shannon)

Binário oficial do nodejs.org, conferido com o SHA-256 publicado, sem scripts
`curl | bash`:

```sh
cd /tmp
curl -fsSLO https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt
F="$(grep -o 'node-v22[^ ]*-linux-x64\.tar\.xz' SHASUMS256.txt)"
curl -fsSLO "https://nodejs.org/dist/latest-v22.x/$F"
sha256sum -c --ignore-missing SHASUMS256.txt      # tem de dizer: OK
sudo tar -xJf "$F" -C /opt
sudo ln -sfn "/opt/${F%.tar.xz}" /opt/node
echo 'export PATH=/opt/node/bin:$HOME/.local/bin:$PATH' >> ~/.bashrc
. ~/.bashrc
mkdir -p ~/.local/bin
corepack enable --install-directory ~/.local/bin   # pnpm na versão que o Shannon fixa
node -v && pnpm -v
```

## 6. Acesso ao repositório privado (só leitura)

Uma chave SSH só desta máquina, registada como deploy key só de leitura no repositório.
Não dá acesso a mais nada da tua conta e não permite push.

```sh
ssh-keygen -t ed25519 -f ~/.ssh/perimetro_ro -C "mint-testes"   # mete uma passphrase
cat ~/.ssh/perimetro_ro.pub
```

No GitHub: repositório `perimetro` > Settings > Deploy keys > Add deploy key > colar a
chave pública, deixar "Allow write access" desligado.

```sh
cat >> ~/.ssh/config <<'CFG'
Host github-perimetro
  HostName github.com
  User git
  IdentityFile ~/.ssh/perimetro_ro
  IdentitiesOnly yes
CFG
ssh -T github-perimetro          # aceitar a impressão digital: SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
git clone github-perimetro:plinx-gif/perimetro.git ~/perimetro
```

Antes de aceitar, confere a impressão digital com a página oficial do GitHub
("GitHub's SSH key fingerprints", em docs.github.com). Se for diferente, não aceites.

## 7. Perímetro: imagens e laboratório

```sh
cd ~/perimetro
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
docker compose -f deploy/compose.yaml -f deploy/lab/compose.lab.yaml build
```

Nomes do laboratório no `/etc/hosts` (só loopback):

```sh
echo "127.0.0.1 perimetro.lab.invalid
127.0.0.2 idp.lab.invalid" | sudo tee -a /etc/hosts
```

Arrancar:

```sh
sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up
```

O `env "PATH=$PATH"` faz o `sudo` usar o Python do `.venv`, que tem as bibliotecas que o
script precisa. A pasta `secrets/` é criada aqui, no `~/perimetro`, e está no
`.gitignore`.

## 8. Confirmar que nada está exposto

```sh
sudo ss -ltnp | grep -v -E '127\.0\.0\.(1|2|53|54)|\[::1\]'
```

Não pode aparecer nenhuma linha com `0.0.0.0`, `*` ou `[::]` que venha do `docker-proxy`
ou do `ollama`. Serviços do próprio Mint (por exemplo `cupsd` em loopback) não contam.
Se aparecer algo inesperado, pára aqui e manda-me a linha.

## 9. Shannon

Segue o `docs/agentes/shannon.md` a partir da secção 1 (Ollama). O passo 4 desse guia já inclui
o `pentest.sh up`; como já o correste aqui, podes saltar essa linha.

Para o ARTEX (black-box, não lê o código), configura o Ollama da mesma forma (secção 1
do `docs/agentes/shannon.md`) e segue o `docs/agentes/artex.md`. Podes usar um, o outro ou os dois.

Depois de configurares o Ollama, confirma que só escuta no endereço interno do Docker:

```sh
sudo ss -ltnp | grep 11434       # 172.17.0.1:11434, nunca 0.0.0.0 nem *
```

## 10. No fim

```sh
cd ~/shannon && ./shannon stop --all
sudo bash ~/perimetro/deploy/lab/shannon/shannon.sh limpar     # tabela nft e regra do ufw
(cd ~/artex && docker compose down); sudo bash ~/perimetro/deploy/lab/artex/artex.sh limpar   # se usaste o ARTEX
sudo env "PATH=$PATH" bash ~/perimetro/deploy/lab/pentest.sh down
sudo systemctl disable --now ollama        # se não o fores usar mais
```

Limpeza completa, quando já não precisares do laboratório:

```sh
sudo sed -i '/\.lab\.invalid$/d' /etc/hosts
rm -rf ~/perimetro-shannon
docker image rm shannon-worker shannon-worker:original
rm -rf ~/artex                              # se usaste o ARTEX (relatórios em ~/artex/data)
docker system prune -a --volumes           # apaga TODAS as imagens e volumes do Docker
```

E no GitHub: Settings > Deploy keys > apagar a `mint-testes`. A partir daí esta máquina
deixa de conseguir ler o repositório, mesmo que alguém fique com ela.

Os relatórios do Shannon ficam na pasta de workspaces do clone `~/shannon`. Guarda o que
for preciso e apaga o resto.

## O que foi verificado e o que não foi

Verificado: as portas publicadas pelos ficheiros Compose do laboratório
(`docker compose config`: só 127.0.0.1:443, 127.0.0.2:443 e 127.0.0.1:8000) e o
`shannon.sh` com o ufw ativo em "deny incoming" (sem a regra o Ollama fica fechado para o
contentor; com ela, 5/5 `ok`; o `limpar` retira a regra; correr `rede` duas vezes não a
duplica).

Não verificado num Mint real: os passos de instalação (driver, Docker, Node) foram
escritos a partir da documentação oficial de cada projeto. Se algum comando falhar,
manda-me a mensagem de erro completa.
