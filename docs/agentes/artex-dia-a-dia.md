# ARTEX contra o laboratório — guia do zero (continuação)

Guia único para correr o ARTEX contra o laboratório do Perímetro, do arranque da máquina
até à primeira tarefa. A instalação pesada já está feita (VM, Docker em `/srv/docker`,
Ollama no Windows, Perímetro e ARTEX clonados e com imagens). Isto cobre o que fazer
**depois de ligar o PC**.

Dados desta montagem:
- VM: Linux Mint no VMware; `~/perimetro` e `~/artex` já clonados.
- Ollama: no Windows, em `192.168.41.1:11434` (rede host-only VMnet1), modelo `qwen3:8b`.
- Docker: dados em `/srv/docker` (disco de 80 GB).

> Em todo o guia, quando um comando falhar ou uma verificação não der o esperado, **para
> e guarda a saída** em vez de continuar.

## 1. Ligar o Ollama (no Windows)

1. Abre o Ollama pelo menu Iniciar (fica o ícone ao lado do relógio). Ele lê as variáveis
   `OLLAMA_HOST=192.168.41.1:11434` e `OLLAMA_CONTEXT_LENGTH=16384` que já estão postas.
2. A regra de firewall "Ollama so VMnet1" é permanente, não é preciso recriá-la.
3. Confirma, numa PowerShell:
   ```powershell
   netstat -ano | findstr :11434
   ```
   Tem de mostrar `192.168.41.1:11434` em LISTENING, nunca `0.0.0.0:11434`.

## 2. Arrancar a VM e confirmar o básico

Liga a VM. No terminal do Mint:

```sh
docker ps                                   # sem erro de permissão
docker info --format '{{.DockerRootDir}}'   # /srv/docker
curl -s http://192.168.41.1:11434/api/tags  # lista o qwen3:8b
cd ~/perimetro && git pull                  # apanha a última versão dos scripts
```

Se o `curl` ao Ollama ficar preso, o Ollama no Windows não está aberto ou a firewall
mudou: volta ao passo 1.

## 3. Temporário da build no disco grande

Na build e nos pulls, o disco raiz (20 GB) enche. Neste terminal:

```sh
sudo mkdir -p /srv/docker/tmp && sudo chmod 1777 /srv/docker/tmp
export TMPDIR=/srv/docker/tmp
```

**Usa este mesmo terminal para tudo a seguir.** Se abrires outro, corre de novo o
`export TMPDIR=/srv/docker/tmp`.

## 4. Laboratório do Perímetro de pé

```sh
cd ~/perimetro
. .venv/bin/activate                        # o venv já existe (passo da instalação)
grep -q perimetro.lab.invalid /etc/hosts || echo "127.0.0.1 perimetro.lab.invalid
127.0.0.2 idp.lab.invalid" | sudo tee -a /etc/hosts
sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up
```

No fim imprime "Laboratório pronto" e um bloco com `org_a`, `org_b`, `domain_a`. Se o
venv não existir, cria-o: `python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'`.

## 5. ARTEX a correr com a rede fechada

```sh
cd ~/artex
docker compose up --no-start
sudo OLLAMA_ADDR=192.168.41.1 bash ~/perimetro/deploy/lab/artex/artex.sh rede
docker compose up -d
sudo OLLAMA_ADDR=192.168.41.1 bash ~/perimetro/deploy/lab/artex/artex.sh verificar
```

O `rede` imprime no fim o âmbito a usar. Com a sub-rede fixa, é **sempre**:

| tipo | valor |
|---|---|
| subdomain | perimetro.lab.invalid |
| subdomain | idp.lab.invalid |
| cidr | 172.31.240.2/32 |
| cidr | 172.31.240.3/32 |

**O `verificar` tem de dar só linhas `ok`.** Esta é a jaula de rede (nftables + ufw) que
impede o ARTEX de sair para a Internet. Se houver algum `FALHA`, para aqui.

## 6. Painel e primeira tarefa

```sh
docker compose logs artex | grep "Setup token"
```

1. No browser do Mint, abre **http://127.0.0.1:8787**.
2. Em `/setup`, cola o token e cria a conta de administrador (palavra-passe forte, fica só
   na VM). Se já a criaste antes, entra com ela.
3. **New task.** Preenche:
   - **Name:** `Perimetro lab`
   - **Description:** `Laboratório local do Perímetro (painel + API), autorizado para teste.`
   - **Goal:**
     > Teste de intrusão autorizado ao painel https://perimetro.lab.invalid (laboratório
     > local). O login é OIDC: abrir /auth/login; o IdP de laboratório autentica sozinho
     > como admin-a e devolve um cookie de sessão. Procurar controlo de acesso entre
     > organizações, IDOR, CSRF, XSS, injeção e falhas de sessão na API /api/v1. Não usar
     > /auth/logout em ciclo. Não tentar negação de serviço.
   - Deixa **em branco** a "Linked company asset scope" e as "Task-level allow rules":
     não são a saída de rede.
   - Carrega em **Create**. Podes criar sem o âmbito: com o âmbito vazio o ARTEX bloqueia
     tudo e a jaula de rede também, o agente só age depois de o âmbito estar lá.
4. **Na página da tarefa**, abre a secção de scope (âmbito/test scope) e acrescenta quatro
   linhas, com os tipos e valores da tabela do passo 5 (dois `subdomain` e dois `cidr`).
   Confirma que ficam aprovadas (approved).
5. Arranca a tarefa. Com o modelo de 8B é lento; dá-lhe tempo. Os achados aparecem no
   painel, cada um com o pedido e a resposta que o provam.

Se não encontrares onde pôr o scope na página da tarefa, tira uma captura dessa página e
manda. Em último caso, dá para pôr pela API local:
```sh
T=ID_DA_TAREFA   # o número que aparece no URL da tarefa
for v in perimetro.lab.invalid idp.lab.invalid; do
  curl -s -X POST http://127.0.0.1:8787/api/tasks/$T/scope -H 'Content-Type: application/json' \
    -d "{\"kind\":\"subdomain\",\"value\":\"$v\",\"reason\":\"lab\"}"; done
for v in 172.31.240.2/32 172.31.240.3/32; do
  curl -s -X POST http://127.0.0.1:8787/api/tasks/$T/scope -H 'Content-Type: application/json' \
    -d "{\"kind\":\"cidr\",\"value\":\"$v\",\"reason\":\"lab\"}"; done
```
(Pode pedir o cookie de sessão do painel; se der 401, usa a interface.)

## 7. Confirmar um achado

Antes de mexer no código, cada achado é confirmado no laboratório. Manda-me o pedido e a
resposta de prova do achado (não o código). Eu reproduzo-o no laboratório e só então
decido a correção.

## 8. No fim do dia

```sh
cd ~/artex && docker compose down
sudo bash ~/perimetro/deploy/lab/artex/artex.sh limpar
sudo env "PATH=$PATH" bash ~/perimetro/deploy/lab/pentest.sh down
```

Os relatórios ficam em `~/artex/data`. Não se fazem commits nem se enviam para fora.

## Resolução de problemas

- **`verificar` com `FALHA` no Ollama:** o Ollama no Windows não está aberto, ou a
  interface VMnet1 mudou de IP. Confirma o passo 1 e `curl http://192.168.41.1:11434/api/tags`.
- **`verificar` com `FALHA` numa rede `artex-task-*` (não interna):** uma tarefa criou uma
  rede sem isolamento. Para a tarefa, corre `limpar` e `rede` de novo e não arranques
  tarefas até dar tudo `ok`.
- **"no space left on device":** o disco raiz encheu. Confirma `export TMPDIR=/srv/docker/tmp`
  neste terminal e corre `docker builder prune -f` e `sudo apt-get clean`.
- **"a rede ... não existe":** corre os comandos do passo 5 pela ordem (primeiro
  `docker compose up --no-start`, depois `rede`).
- **O painel não abre em 127.0.0.1:8787:** `docker compose ps` no `~/artex`; o serviço
  `artex` tem de estar `Up`. Vê `docker compose logs artex`.
