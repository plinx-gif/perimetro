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

## KEK num KMS (OpenBao ou Vault)

Opcional, recomendado em produção (ADR 0041). A KEK passa a viver no motor Transit do
OpenBao (MPL-2.0) ou do HashiCorp Vault e nunca chega ao anfitrião do Perímetro.

1. No KMS: ativar o Transit e criar a chave, derivada (a organização é o contexto):

   ```bash
   bao secrets enable transit
   bao write -f transit/keys/perimetro type=aes256-gcm96 derived=true
   ```

2. Política só com o necessário, e um token para ela (de preferência emitido pelo agente
   do OpenBao/Vault com AppRole, que o escreve e renova num ficheiro):

   ```hcl
   path "transit/encrypt/perimetro" { capabilities = ["update"] }
   path "transit/decrypt/perimetro" { capabilities = ["update"] }
   path "transit/rewrap/perimetro"  { capabilities = ["update"] }
   ```

3. Token em `secrets/kms_token.txt` (0640, grupo 10001) e a CA do certificado do KMS em
   `secrets/kms_ca.pem` (se for de uma CA pública, a lista do sistema serve). Criar a
   rede que liga o processador ao KMS (`docker network create perimetro-kms` e ligar o
   KMS a ela) e definir `PERIMETRO_KMS_ADDR=https://...`.
4. Passar as DEK da KEK local para o KMS, com a KEK antiga como anterior:

   ```bash
   docker compose -f compose.yaml -f compose.kms.yaml run --rm --no-deps \
     -v "$PWD/../secrets/postgres_owner.txt:/run/secrets/postgres_owner:ro" \
     -e PERIMETRO_DB_OWNER_PASSWORD_FILE=/run/secrets/postgres_owner \
     -e PERIMETRO_KEK_PREVIOUS_FILE=/run/secrets/kek -e PERIMETRO_KEK_PREVIOUS_ID=kek-1 \
     --entrypoint python processor -I -m perimetro.db.cli migrate-kms
   ```

   Corre como `perimetro_owner` (como o `rotate-kek`): a palavra-passe dele só entra
   neste contentor efémero, nunca no processador em serviço. Pode ser repetido. As provas
   não são reescritas: só a DEK de cada organização muda de embrulho.
5. Arrancar com o overlay: `docker compose -f compose.yaml -f compose.kms.yaml up -d`.
   Guardar a KEK antiga no cofre enquanto houver backups feitos com ela (90 dias).

Rotação: `bao write -f transit/keys/perimetro/rotate` e depois `perimetro.db.cli
rewrap-kms` (mesmo comando do passo 4, sem as variáveis da KEK anterior; o processo
completo é provado no CI por `deploy/tests/kms_e2e.sh`, com um OpenBao real). As DEK passam
para a versão nova sem saírem do KMS. Com o KMS em baixo, o processador tenta de novo
como faz com a BD; o resto do Perímetro continua a funcionar.

## Break-glass da KEK (Shamir)

A `kek.b64` abre todas as provas e todos os backups. Guardá-la num só sítio é arriscar
perdê-la (e com ela os dados cifrados) ou dá-la toda a quem tiver esse sítio. A partilha
de Shamir (ADR 0050) divide-a em N partes, das quais quaisquer K a reconstroem; com
menos de K não se sabe nada sobre ela.

Exemplo para uma PME: 5 partes, mínimo 3. Uma para cada sócio ou responsável, uma no
cofre do banco, uma com o contabilista ou o advogado. Ninguém sozinho abre nada; a
saída de duas pessoas não impede a recuperação.

Partir (num posto sem rede, com a imagem perimetro-app; apagar o terminal no fim):

    docker run --rm -i --network none ghcr.io/plinx-gif/perimetro-app@<digest> \
      perimetro.core.shamir partir --partes 5 --minimo 3 < /caminho/kek.b64

Cada linha é uma parte (`PERIMETRO-KEK-3-<índice>-<impressão>-<dados>-<verificação>`).
Imprimir cada uma numa folha separada, entregar em mão e registar quem tem qual índice.
O código final apanha erros de cópia; a impressão diz a que KEK a parte pertence.

Reconstituir (incidente, perda do anfitrião ou do cofre):

    mkdir recuperada && chown 10001 recuperada
    docker run --rm -i --network none -v "$PWD/recuperada:/out" \
      ghcr.io/plinx-gif/perimetro-app@<digest> perimetro.core.shamir juntar --saida /out/kek.b64 < partes.txt

`partes.txt` tem K partes, uma por linha (maiúsculas, minúsculas e espaços servem). A KEK
vai direta para um ficheiro novo com 0400 (nunca para o terminal) e o comando mostra só
a impressão. Se a KEK reconstruída não corresponder à impressão, ou se o ficheiro já
existir, o comando falha em vez de escrever. Depois de usar o break-glass, rodar a KEK
(secção acima) e partir a nova: as partes antigas passaram por mais mãos.

Ensaio: uma vez por ano, juntar K partes num posto sem rede e confirmar que a impressão
coincide com a da KEK em uso (`python -m perimetro.core.shamir` falha se não coincidir).
Com a KEK no KMS (secção anterior), o equivalente é a partilha de Shamir das chaves de
abertura do próprio OpenBao (`bao operator init -key-shares=5 -key-threshold=3`).

## Filas do broker

As filas são duráveis (ADR 0050): o worker e o processador passam cada mensagem para uma
lista "em curso" própria (`perimetro:em-curso:<fila>:<consumidor>`) e só a apagam depois
de a tratar. Um contentor que morra a meio retoma o passo ao arrancar; com a BD ou o KMS
em baixo, o processador devolve o resultado à fila e espera. O broker grava em AOF, por
isso as filas também sobrevivem a um reinício do Redis.

Ver o que está pendente (com a palavra-passe do papel respetivo):

    redis-cli --user processor --pass "$(cat broker_processor.txt)" LLEN perimetro:results
    redis-cli --user processor --pass "$(cat broker_processor.txt)" LRANGE perimetro:em-curso:results:processor 0 -1

Com mais do que uma réplica do mesmo papel, dar a cada uma o seu `PERIMETRO_CONSUMER`
(letras minúsculas, algarismos e hífen); senão uma retomaria o trabalho da outra.

## Retenção

Automática, de hora a hora, no orquestrador: provas de achados não vistos há 90 dias e
entregas de alertas terminadas há 90 dias. Nada a fazer.

## Provas no painel

"Abrir prova" pede ao processador que decifre a prova daquele achado (ADR 0053). Se o painel
responder que a prova não pôde ser aberta, o processador está parado, ou o KMS ou a chave em
rotação não respondem: `docker compose logs processor`. Cada organização abre até 60 provas
por hora.

Quem abriu o quê fica em `perimetro.audit_log`: `finding.prova_pedida` (escrito pela API, com
o IP), `finding.prova_aberta` e `finding.prova_recusada` (escritos pelo processador).

## Verificar uma versão

Cada versão no GHCR está assinada pelo digest e leva o SBOM CycloneDX como atestado.
Desde a v1.3.0 há duas assinaturas por imagem; basta uma, mas a primeira é a
recomendada:

1. Sem chave (ADR 0043): certificado do Sigstore emitido ao workflow `release.yml`
   deste repositório, na tag da versão, com entrada no registo público Rekor. Não há
   chave para roubar nem para distribuir; quem verifica fixa a identidade.
2. Com a chave do projeto (ADR 0023): `cosign.pub` do repositório, sem Rekor. Serve
   para verificar sem rede ou versões anteriores à v1.3.0.

```sh
# cosign 3.x. Use sempre o digest (imagens.txt da Release), nunca só a tag.
IMG=ghcr.io/plinx-gif/perimetro-app@sha256:...
TAG=v1.3.0
ID=(--certificate-identity "https://github.com/plinx-gif/perimetro/.github/workflows/release.yml@refs/tags/$TAG"
    --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify "${ID[@]}" "$IMG"
cosign verify-attestation "${ID[@]}" --type cyclonedx "$IMG" \
  | jq -r '.payload' | base64 -d | jq '.predicate.components | length'

# Alternativa com chave (sem Rekor, por isso --insecure-ignore-tlog):
cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMG"
```

Para todas as imagens de uma vez, com o SBOM comparado ao da Release:
`bash deploy/release/verify_keyless.sh imagens.txt pasta-dos-sbom v1.3.0`. Os SBOM, os
digests e o `SHA256SUMS` estão anexados a cada Release.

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

## IPv6 na zona de scan

A bridge da zona de scan tem IPv6 (prefixo ULA `fd7a:5c2e:91b4:250::/64`, NAT66 do
Docker à saída) e o egress abre pares por família (ADR 0042). Para testar alvos IPv6
reais, o anfitrião precisa de:

- IPv6 com rota para a Internet (`ip -6 route show default` não pode vir vazio);
- `ip6tables` do Docker ligado (por omissão desde o Docker 27; não o desligar em
  `/etc/docker/daemon.json`);
- `net.bridge.bridge-nf-call-ip6tables=1`, que o `deploy/scripts/host_prereqs.sh` já
  ativa e confirma.

Sem IPv6 no anfitrião, apagar `PERIMETRO_WORKER_IPS6` do serviço `egress-controller`: os
alvos IPv6 deixam de abrir egress e aparecem no registo como `ipv6_sem_rota`. O resto da
política (bloqueio de redes privadas, anti-spoofing) continua ativo nas duas famílias.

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
