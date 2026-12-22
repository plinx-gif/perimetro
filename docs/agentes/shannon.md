# Shannon contra o laboratório, com modelo local

O [Shannon](https://github.com/KeygraphHQ/shannon) (AGPL-3.0) é um pentester autónomo: lê
o código, procura caminhos de ataque e tenta explorá-los contra a aplicação a correr. Aqui
corre todo na tua máquina:

- o modelo é local (Ollama), por isso o código não sai do computador;
- a Keygraph não recebe nada; este guia usa o código-fonte num commit fixo, sem `npx`;
- o Shannon fica numa rede Docker que só chega ao laboratório e ao Ollama: sem Internet
  e sem o resto do anfitrião (provado por `shannon.sh verificar`).

Requisitos: Linux x86_64 (Ubuntu 22.04 ou 24.04), Docker com Compose v2, Node.js 22 e
pnpm, a GPU com os drivers instalados, e o laboratório do Perímetro já a funcionar
(`docs/pentest.md`, secção 3). O WSL2 em Windows não foi testado. Para preparar um
Linux Mint de raiz (firewall, driver, Docker, Node, acesso só de leitura ao repositório),
começa pelo `docs/agentes/mint.md`.

Com o ufw ativo, o `shannon.sh rede` acrescenta a única regra precisa (entrada na porta
do Ollama, só a partir da bridge do Shannon) e o `shannon.sh limpar` retira-a.

Com 8 GB de VRAM só cabem modelos de 7–8B. Funcionam, mas falham passos e inventam mais
do que um modelo grande. Qualquer achado tem de ser confirmado à mão antes de contar.

## 1. Ollama

```sh
curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh
less /tmp/ollama-install.sh            # ler antes de correr
sh /tmp/ollama-install.sh
```

O Ollama tem de escutar no gateway do Docker (172.17.0.1), não em todas as interfaces,
para não ficar exposto na rede local. Esse endereço só existe depois de o Docker arrancar,
daí o `After=docker.service`. E precisa de contexto maior do que o de omissão:

```sh
sudo systemctl edit ollama
# no editor, acrescentar:
#   [Unit]
#   After=docker.service
#   Requires=docker.service
#   [Service]
#   Environment="OLLAMA_HOST=172.17.0.1:11434"
#   Environment="OLLAMA_CONTEXT_LENGTH=16384"
sudo systemctl restart ollama
OLLAMA_HOST=172.17.0.1:11434 ollama pull qwen3:8b
OLLAMA_HOST=172.17.0.1:11434 ollama run qwen3:8b "responde só: ok"
```

Se o `ip -4 addr show docker0` mostrar outro endereço, usa esse no lugar de 172.17.0.1.
Outro modelo com suporte a ferramentas serve, desde que mudes o `id` em
`deploy/lab/shannon/models.json` e o `SHANNON_AI_MODEL`.

## 2. Shannon a partir do código, num commit fixo

```sh
git clone https://github.com/KeygraphHQ/shannon.git ~/shannon
cd ~/shannon
git checkout ccd96a2          # commit revisto (02/12/2026)
pnpm install --frozen-lockfile
pnpm build
./shannon build               # constrói a imagem local "shannon-worker"
```

## 3. Cópia limpa do Perímetro para o Shannon ler

O Shannon lê o repositório que lhe indicares (só leitura). Usa um clone novo, sem a pasta
`secrets/` do laboratório:

```sh
git clone ~/perimetro ~/perimetro-shannon
```

## 4. Laboratório, rede fechada e CA

```sh
cd ~/perimetro
sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up
sudo bash deploy/lab/shannon/shannon.sh imagem    # o browser do Shannon confia na CA do lab
(cd ~/shannon && docker compose up -d)            # Temporal do Shannon: cria a shannon-net
sudo bash deploy/lab/shannon/shannon.sh rede
sudo bash deploy/lab/shannon/shannon.sh verificar
```

O `verificar` tem de mostrar 5 linhas `ok`: painel e IdP abertos, `1.1.1.1` e a porta 22
do anfitrião fechados, Ollama aberto. Se alguma der `FALHA`, não continues.

A rede tem de estar fechada antes do primeiro `./shannon start`: é por isso que o
Temporal arranca primeiro, à mão, com o mesmo Compose que o Shannon usa.

## 5. Correr

```sh
cd ~/shannon
export SHANNON_AI_API_KEY=ollama
export SHANNON_AI_MODEL=ollama:qwen3:8b
export SHANNON_FORWARD_HOSTS=0        # não copiar o /etc/hosts do anfitrião
export SHANNON_MAX_CONCURRENCY=1      # uma GPU de 8 GB não aguenta agentes em paralelo
export SHANNON_AGENT_TIMEOUT_HOURS=6
P=~/perimetro/deploy/lab/shannon

# Primeiro só o login, para confirmar que chega ao painel:
./shannon start -u https://perimetro.lab.invalid -r ~/perimetro-shannon \
  -c $P/config.yaml --models-config $P/models.json --validate-auth

# Depois o teste completo:
./shannon start -u https://perimetro.lab.invalid -r ~/perimetro-shannon \
  -c $P/config.yaml --models-config $P/models.json -w perimetro-lab
./shannon logs perimetro-lab
```

Depois de cada `start`, se o worker foi recriado, confirma que a rede continua fechada
com `sudo bash ~/perimetro/deploy/lab/shannon/shannon.sh verificar`.

## 6. Fim

```sh
cd ~/shannon && ./shannon stop --all
sudo bash ~/perimetro/deploy/lab/shannon/shannon.sh limpar
sudo bash ~/perimetro/deploy/lab/pentest.sh down
```

O relatório fica na pasta de workspaces do Shannon. Para analisarmos um achado, partilha
o relatório ou o pedido e resposta de prova, não o código.

## O que foi verificado e o que não foi

Verificado no laboratório: `shannon.sh rede` e `verificar` (painel e IdP acessíveis pela
`shannon-net`, Internet e anfitrião bloqueados com contadores no nftables, porta do Ollama
aberta, também com o ufw ativo em "deny incoming") e o login OIDC completo a partir dessa rede com a CA do laboratório.

Não verificado: a construção da imagem do Shannon (a base vem de `cgr.dev`, inacessível
no ambiente onde isto foi preparado), a confiança do Chromium do Shannon na CA através
do Dockerfile que o `shannon.sh imagem` gera, e o comportamento de um modelo de 8B. Se o `--validate-auth` falhar
com erro de certificado, guarda a mensagem: o ajuste é nesse Dockerfile, dentro do `shannon.sh`.
