# ARTEX contra o laboratório, com modelo local

O [ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0) é um pentester autónomo
**black-box**: ataca a aplicação a correr e não lê o código. Um planeador divide o
objetivo em tarefas, os workers correm ferramentas reais e cada achado fica ligado ao
pedido e à resposta que o provam. Complementa o Shannon (`docs/agentes/shannon.md`), que lê o
código.

Como aqui está montado:

- o ARTEX não recebe o repositório do Perímetro, só ataca o laboratório pela rede;
- o modelo é local (Ollama) e a verificação de atualizações fica desligada (é opcional
  no ARTEX e está desligada por omissão);
- as redes do ARTEX só chegam ao laboratório e ao Ollama: sem Internet e sem o resto do
  anfitrião, mesmo que o filtro de âmbito do próprio ARTEX falhe (`artex.sh verificar`).

## Antes de começar: o socket Docker

O ARTEX cria um contentor por tarefa através do socket Docker. Quem tem o socket tem, na
prática, root na máquina. Por isso:

- corre-o só na VM ou máquina de testes do `docs/agentes/mint.md`, nunca num servidor com o
  Perímetro real nem no teu PC pessoal;
- a VM deve estar em NAT (não em modo bridge na rede de casa);
- a rede fechada do `artex.sh` protege contra o agente e as ferramentas. Não protege
  contra o próprio ARTEX, se ele fosse malicioso: esse limite é a VM.

Versão fixada: `v0.7.1`, commit `6479ed70f339057118e32b93df238850eed658b7` (01/12/2026).
A `v0.7.2` saiu a 14/12 e ainda não cumpre a regra dos 7 dias. O projeto é recente
(julho de 2026) e muda muito depressa, por isso não se segue o `main`.

Requisitos: o Mint preparado pelo `docs/agentes/mint.md` até ao passo 8, o Ollama configurado
como no `docs/agentes/shannon.md` (secção 1) ou no PC físico (secção 0 abaixo) e o laboratório
a correr (`pentest.sh up`).

## 0. VM no VMware com o modelo no PC físico (Windows)

Numa VM, a GPU do PC normalmente não chega ao convidado. O caminho mais simples é
correr o Ollama no Windows, na GPU, a escutar **só** na rede host-only do VMware
(VMnet1), e a VM falar com ele por aí. A rede de casa nunca vê o Ollama.

VM: 16 GB de RAM, 6 CPUs, adaptador NAT (não Bridged), um segundo adaptador Host-only e
um disco novo de 80 GB para o Docker.

### Disco novo para o Docker (na VM)

```sh
lsblk                                   # o disco novo aparece sem partições, ex.: sdb 80G
sudo mkfs.ext4 -L docker /dev/sdb       # confirma o nome no lsblk antes de correr
sudo mkdir -p /srv/docker
echo 'LABEL=docker /srv/docker ext4 defaults,noatime 0 2' | sudo tee -a /etc/fstab
sudo mount /srv/docker
sudo systemctl stop docker docker.socket
echo '{ "data-root": "/srv/docker" }' | sudo tee /etc/docker/daemon.json
sudo systemctl start docker
docker info --format '{{.DockerRootDir}}'   # /srv/docker
```

### Ollama no Windows (PowerShell)

O IP da VMnet1 vem do `ipconfig` ("VMware Network Adapter VMnet1"); nos exemplos,
`192.168.56.1`.

1. Instala o Ollama para Windows a partir de ollama.com/download.
2. Variáveis de ambiente do utilizador (Definições > Sistema > Acerca de > Definições
   avançadas do sistema > Variáveis de ambiente):
   `OLLAMA_HOST` = `192.168.56.1:11434` e `OLLAMA_CONTEXT_LENGTH` = `16384`.
   Fecha o Ollama no ícone da barra de tarefas e volta a abri-lo.
3. Modelo:
   ```powershell
   $env:OLLAMA_HOST = "192.168.56.1:11434"
   ollama pull qwen3:8b
   ```
4. Firewall do Windows, numa PowerShell como administrador: entrada na porta 11434 só
   pela VMnet1 e só a partir da rede dela. Se o Windows perguntar se o Ollama pode usar a
   rede, recusa em redes públicas e privadas: esta regra chega.
   ```powershell
   New-NetFirewallRule -DisplayName "Ollama so VMnet1" -Direction Inbound -Action Allow `
     -Protocol TCP -LocalPort 11434 -LocalAddress 192.168.56.1 -RemoteAddress 192.168.56.0/24 `
     -InterfaceAlias "VMware Network Adapter VMnet1"
   ```
5. Na VM, confirma: `curl -s http://192.168.56.1:11434/api/tags` lista o `qwen3:8b`.

No passo 2 deste guia usa esse IP em vez de `host.docker.internal`
(`ARTEX_LLM_BASE_URL=http://192.168.56.1:11434/v1` e
`ARTEX_LLM_PRIVATE_ENDPOINTS=192.168.56.1:11434`), e no passo 4 corre o `artex.sh` com
`OLLAMA_ADDR`:

```sh
sudo OLLAMA_ADDR=192.168.56.1 bash ~/perimetro/deploy/lab/artex/artex.sh rede
sudo OLLAMA_ADDR=192.168.56.1 bash ~/perimetro/deploy/lab/artex/artex.sh verificar
```

Com `OLLAMA_ADDR`, só a rede do painel chega a esse IP, e só à porta 11434 (o `verificar`
confirma que a 445, partilhas do Windows, fica fechada). Com o ufw ativo, o script abre
apenas essa rota (`ufw route`) e o `limpar` retira-a. No fim, no Windows:
`Remove-NetFirewallRule -DisplayName "Ollama so VMnet1"`.

## 1. Código do ARTEX na versão fixada

```sh
git clone https://github.com/BaaRai/ARTEX.git ~/artex
cd ~/artex
git checkout v0.7.1
test "$(git rev-parse HEAD)" = 6479ed70f339057118e32b93df238850eed658b7 && echo "commit certo"
```

Não uses o `install.sh` nem o `update.sh` do ARTEX: fazem mais do que o necessário e o
`update.sh` muda de versão.

## 2. Configuração (.env)

```sh
cd ~/artex
cp .env.example .env
set_env() { if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
set_env POSTGRES_PASSWORD "$(openssl rand -hex 24)"
set_env ARTEX_RUNNER_TOKEN "$(openssl rand -hex 32)"
set_env ARTEX_BIND_ADDR 127.0.0.1
set_env ARTEX_LLM_PROVIDER ollama
set_env ARTEX_LLM_MODEL qwen3:8b
set_env ARTEX_LLM_BASE_URL http://host.docker.internal:11434/v1
set_env ARTEX_LLM_PRIVATE_ENDPOINTS host.docker.internal:11434
set_env ARTEX_NOISE_PROFILE balanced
chmod 600 .env
grep -E '^(ARTEX_BIND_ADDR|ARTEX_LLM_|ARTEX_UPDATE_CHECK)' .env
```

O `ARTEX_UPDATE_CHECK` não pode aparecer com `1`. O painel fica só em
`127.0.0.1:8787`.

## 3. Imagens

```sh
cd ~/artex
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
sudo bash ~/perimetro/deploy/lab/artex/artex.sh imagem   # painel e worker confiam na CA do lab
```

O `imagem` guarda as originais como `artex:sem-ca` e `artex-worker:sem-ca`. A CA entra
no armazém do sistema, nas variáveis de CA (curl, Python, Node) e na base NSS do
Chromium do painel.

## 4. Redes fechadas antes de arrancar

```sh
cd ~/artex
docker compose up --no-start                     # cria a rede do painel sem arrancar nada
sudo bash ~/perimetro/deploy/lab/artex/artex.sh rede   # cria e fecha também a egress-net
docker compose up -d
sudo bash ~/perimetro/deploy/lab/artex/artex.sh verificar
```

A `egress-net` (a rede de saída das tarefas) não é criada pelo `up --no-start`, porque
nenhum serviço de arranque a usa; é o `rede` que a cria e fecha antes de o ARTEX
arrancar (o runner do ARTEX reutiliza-a depois). O `rede` mostra no fim o âmbito a usar
nas tarefas (dois domínios e dois IP /32). O
`verificar` tem de dar só linhas `ok`:

- rede do painel: laboratório aberto, `1.1.1.1` e porta 22 do anfitrião fechados,
  Ollama aberto;
- `egress-net`: laboratório aberto, Internet, porta 22 e Ollama fechados;
- cada rede `artex-task-*`: `internal=true`.

Se alguma linha der `FALHA`, pára e manda-me a saída.

## 5. Primeiro acesso e tarefa

```sh
docker compose logs artex | grep "Setup token"
```

Abre `http://127.0.0.1:8787`, cola o token em `/setup` e cria a conta de administrador
com uma palavra-passe forte (fica só nesta VM).

No formulário **New task**, preenche só Name, Description e Goal e carrega em **Create**.
O âmbito **não** está nesse formulário: a "Linked company asset scope" liga uma empresa
(não temos) e as "allow rules" são permissões de teste, não a saída de rede.

O âmbito de rede põe-se **na página da tarefa, depois de a criares**, na secção de scope
(botão de adicionar), uma linha por entrada, com estes tipos e valores (os IP são fixos,
`artex.sh rede` com a sub-rede 172.31.240.0/24):

| tipo | valor |
|---|---|
| subdomain | perimetro.lab.invalid |
| subdomain | idp.lab.invalid |
| cidr | 172.31.240.2/32 |
| cidr | 172.31.240.3/32 |

Sem os CIDR, o proxy do ARTEX recusa a ligação, porque os IP do laboratório são privados.
Nada fora do laboratório no âmbito. Podes carregar em Create antes de pôr o âmbito: com o
âmbito vazio o ARTEX bloqueia tudo e a jaula de rede também, e o agente só age depois.

Objetivo (Goal), por exemplo:

> Teste de intrusão autorizado ao painel https://perimetro.lab.invalid (laboratório
> local). O login é OIDC: abrir /auth/login, o IdP de laboratório autentica sozinho
> como admin-a e devolve um cookie de sessão. Procurar falhas de controlo de acesso
> entre organizações, IDOR, CSRF, XSS, injeção e falhas de sessão na API /api/v1.
> Não usar /auth/logout em ciclo. Não tentar negação de serviço.

Depois de cada tarefa nova, corre outra vez o `verificar`, que confirma também a rede
`artex-task-*` dessa tarefa.

## 6. Fim

```sh
cd ~/artex && docker compose down
sudo bash ~/perimetro/deploy/lab/artex/artex.sh limpar
sudo env "PATH=$PATH" bash ~/perimetro/deploy/lab/pentest.sh down
```

Os relatórios e o tráfego de prova ficam em `~/artex/data`. Para analisarmos um achado,
manda o pedido e a resposta de prova; eu confirmo no laboratório antes de mexer no
código. Para apagar tudo: `docker compose down -v` e `rm -rf ~/artex`.

## O que foi verificado e o que não foi

Verificado, com contentores substitutos nas mesmas redes (`artex_default`,
`egress-net` e `artex-task-*` interna), com o ufw ativo em "deny incoming":

- todas as linhas do `verificar` deram `ok`;
- uma rede `artex-task-*` que não seja interna dá `FALHA`;
- sem a regra do ufw, o Ollama fica fechado para o painel;
- o nftables conta os pacotes descartados;
- correr `rede` duas vezes não duplica nada, e o `limpar` retira tudo sem mexer nas
  regras do Shannon;
- o `imagem` foi corrido duas vezes sobre imagens substitutas (com root e com o
  utilizador 10001): a CA entra no sistema e no NSS, o utilizador original é reposto e
  a original não é estragada.

Também verificado o Ollama noutra máquina (`OLLAMA_ADDR`), com um anfitrião simulado
atrás de encaminhamento e o ufw ativo: sem a regra `ufw route` a ligação é recusada; com
ela, só a porta do Ollama abre a partir do painel, a 445 do mesmo anfitrião fica fechada,
a `egress-net` não lhe chega e um valor que não seja IPv4 é recusado. Também confirmado
que o `rede` cria a `egress-net` quando o `up --no-start` não a criou.

Não verificado: as imagens reais do ARTEX (dependem do repositório Debian, inacessível
no ambiente onde isto foi preparado), o painel, a configuração do Ollama pelo `.env` e o
comportamento de um modelo de 8B. Os achados de um modelo pequeno têm de ser
confirmados à mão.

Risco residual conhecido: as consultas DNS dos contentores passam pelo DNS interno do
Docker, que responde aos nomes do laboratório e reencaminha os outros para o resolver
do anfitrião. Um nome fora do laboratório pode sair como consulta DNS, mas a ligação a
esse destino continua bloqueada.
