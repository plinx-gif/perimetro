# Operação

Tarefas de manutenção de uma instalação auto-alojada. Os comandos correm em `deploy/`.

## Backups

Criar (por exemplo, diariamente por cron):

```bash
python3 scripts/backup.py criar /var/backups/perimetro-$(date +%F).pbk
```

O ficheiro fica cifrado para `secrets/backup-pub.pem`. A chave privada
`secrets/backup-key.pem` é gerada pelo `init_secrets.py` e deve ser copiada para o cofre
do operador e apagada do servidor. Sem ela não há reposição.

Repor (sempre numa base de dados nova):

```bash
python3 scripts/backup.py repor perimetro-2026-12-15.pbk /caminho/backup-key.pem perimetro_reposta
```

Depois de validar a BD reposta, aponte os serviços para ela (`PERIMETRO_DB_NAME`) ou
troque os nomes das bases de dados com o serviço parado. As provas só abrem com a KEK
que estava em uso no dia do backup (ver rotação abaixo).

## Rotação da KEK

1. Gerar a KEK nova (32 bytes em base64) num ficheiro do utilizador 10001, com 0400:

   ```bash
   python3 -c 'import base64,os;print(base64.b64encode(os.urandom(32)).decode())' > ../secrets/kek-2.b64
   sudo chown 10001:10001 ../secrets/kek-2.b64 && sudo chmod 0400 ../secrets/kek-2.b64
   ```

2. Dar as duas ao processador e reiniciá-lo: a nova em `kek` (`PERIMETRO_KEK_ID=kek-2`) e
   a antiga em `PERIMETRO_KEK_PREVIOUS_FILE` e `PERIMETRO_KEK_PREVIOUS_ID=kek-1`.
3. Re-embrulhar as chaves de dados (papel de manutenção):

   ```bash
   docker compose run --rm --no-deps \
     -v "$PWD/../secrets/kek.b64:/run/secrets/kek_antiga:ro" \
     -v "$PWD/../secrets/kek-2.b64:/run/secrets/kek_nova:ro" \
     -e PERIMETRO_KEK_FILE=/run/secrets/kek_antiga -e PERIMETRO_KEK_ID=kek-1 \
     -e PERIMETRO_NEW_KEK_FILE=/run/secrets/kek_nova -e PERIMETRO_NEW_KEK_ID=kek-2 \
     db-init perimetro.db.cli rotate-kek
   ```

   Pode ser repetido: só toca no que ainda está na KEK antiga.
4. Tirar a KEK anterior do processador. Guardar a antiga no cofre enquanto houver
   backups feitos com ela (90 dias).

## Retenção

Automática, de hora a hora, no orquestrador: provas de achados não vistos há 90 dias e
entregas de alertas terminadas há 90 dias. Nada a fazer.

## Verificar uma versão

Cada versão no GHCR está assinada pelo digest com a chave do projeto e leva o SBOM
CycloneDX como atestado (ADR 0023). Antes de instalar ou atualizar:

```sh
# cosign 3.x; cosign.pub vem do repositório (deploy/release/cosign.pub) ou da Release.
IMG=ghcr.io/plinx-gif/perimetro-app@sha256:...   # digest de imagens.txt da Release
cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMG"
cosign verify-attestation --key cosign.pub --insecure-ignore-tlog=true --type cyclonedx "$IMG" \
  | jq -r '.payload' | base64 -d | jq '.predicate.components | length'
```

`--insecure-ignore-tlog` é esperado: as assinaturas não vão para o registo público do
Sigstore enquanto o repositório for privado. Use sempre o digest, nunca só a tag. Os
SBOM, os digests e o `SHA256SUMS` estão anexados a cada Release.

## Limite de pedidos

O BFF limita pedidos por IP, por sessão e no login (ADR 0028). Os valores por omissão
servem um escritório atrás de um IP público; para mudar, definir no serviço `bff`:

```yaml
environment:
  PERIMETRO_BFF_LIMITS: ip=20:200,auth=1:30,session=10:100  # por segundo : rajada
```

Cada recusa aparece no registo de segurança como `limite de pedidos atingido` (uma
linha por IP ou sessão e por minuto). O limite é de cada processo: com várias réplicas
do BFF multiplica-se pelo número de réplicas, por isso nesse caso deve ser aplicado no
balanceador.

## Workers no gVisor (opcional)

Põe nmap, httpx e nuclei atrás de um kernel em espaço de utilizador (ADR 0029). No
anfitrião, como root (reinicia o Docker):

```sh
sudo bash deploy/scripts/install_gvisor.sh
cd deploy
docker compose -f compose.yaml -f compose.gvisor.yaml up -d
docker inspect --format '{{.Name}} {{.HostConfig.Runtime}}' $(docker compose ps -q worker-ports worker-web worker-vuln)
```

As três linhas devem dizer `runsc`. Para validar no próprio anfitrião:
`sudo PERIMETRO_RUNTIME=runsc bash deploy/tests/compromised_worker.sh`.

## Contas em fugas de dados (Have I Been Pwned)

Opcional (ADR 0040). Precisa de uma chave paga da API do HIBP e de verificar cada domínio
do cliente no painel do HIBP (Domain search); o HIBP só responde por domínios
verificados por quem pergunta.

1. Pôr a chave em `secrets/hibp_key.txt` (uma linha) e reiniciar o serviço intel.
   Instalações anteriores à v1.3: correr de novo `deploy/scripts/init_secrets.py`, que
   cria o ficheiro vazio sem mexer nos outros segredos.
2. O intel consulta uma vez por dia todos os domínios verificados no Perímetro, com uma
   pausa entre pedidos (`PERIMETRO_HIBP_PAUSE_SECONDS`, 6,5 s por omissão, para o
   limite da chave mais barata). Para consultar já:
   `docker compose exec intel python -I -m perimetro.intel.service fugas`.
3. Um domínio não verificado no HIBP aparece nos registos do intel ("HIBP sem resposta
   útil", 403) e não impede os outros.

Os endereços de email não ficam na BD: o achado diz quantas contas, em que fugas e
quando. A lista de contas está no painel do HIBP.

## Anfitrião (CIS Docker, secções 1 a 3)

O CI verifica as imagens e os contentores (secções 4 e 5 do CIS Docker Benchmark). A
configuração do anfitrião depende de cada instalação. Antes de pôr o Perímetro em
produção, correr o docker-bench-security completo no servidor:

```
git clone --depth 1 --branch v1.6.1 https://github.com/docker/docker-bench-security
cd docker-bench-security && sudo ./docker-bench-security.sh -c host_configuration,docker_daemon_configuration,docker_daemon_files
```

Pontos que mais importam aqui: partição própria para `/var/lib/docker`, auditd nos
ficheiros do Docker, `live-restore` e `userland-proxy: false` no daemon, e o socket do
Docker só acessível a root (nenhum serviço do Perímetro o monta).

Publicar também o registo CAA do domínio do painel (por exemplo
`0 issue "letsencrypt.org"`), que o testssl.sh do CI não consegue verificar num
domínio de laboratório.
