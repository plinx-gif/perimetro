# ADR 0029: gVisor como runtime opcional dos workers

- Estado: Aceite (15/12/2026).

## Contexto
Os workers correm nmap, httpx e nuclei contra alvos externos e leem respostas que um
atacante controla. Se uma destas ferramentas tiver uma falha explorável, o código do
atacante corre no worker. As barreiras atuais (utilizador sem privilégios, sem
capacidades, rootfs read-only, seccomp por omissão, no-new-privileges, egress por
nftables) limitam o que esse código faz, mas todas assentam no mesmo kernel do
anfitrião: uma falha no kernel acessível por uma syscall permitida quebra tudo.

## Decisão
- `deploy/compose.gvisor.yaml`: overlay opcional que põe os três workers no runtime
  `runsc` do gVisor. O gVisor implementa as syscalls num kernel em espaço de
  utilizador (Sentry); o kernel do anfitrião só vê um conjunto pequeno de syscalls
  vindas do próprio gVisor.
- `deploy/scripts/install_gvisor.sh`: instala a release 20261130.0 (publicada a
  02/12/2026, mais de 7 dias antes da adoção), verifica o SHA-512 antes de instalar e
  regista o runtime no `daemon.json` sem apagar outras opções. Não usa `runsc
  install`, que descarrega binários auxiliares sem verificação.
- O DNS embutido do Docker (127.0.0.11) não funciona dentro do gVisor, porque depende
  de regras iptables no namespace do contentor. O overlay fixa `broker-scan` no
  `/etc/hosts` (IP fixo da rede scan-broker). Os alvos já eram resolvidos pelo
  resolver fixo, por isso nada mais muda.
- Fica opcional: exige instalar um runtime no anfitrião e custa desempenho nas
  ferramentas com muita rede (a pilha de rede do gVisor é mais lenta que a do Linux).

## Testes
- `deploy/tests/compromised_worker.sh` aceita `PERIMETRO_RUNTIME=runsc`, confirma o
  runtime efetivo com `docker inspect` (um runsc mal registado não passa por runc) e
  repete as 43 tentativas de fuga, o contentor intruso e o teste ponta a ponta com um
  scan nmap real. Corre no CI com runc e com runsc.
- Resultado: 43/43 bloqueadas também com runsc, com os bloqueios visíveis nos
  contadores do nftables do anfitrião. O tráfego do gVisor sai pela mesma veth e
  continua sujeito à política de egress.
- `tests/test_compose_policy.py`: o overlay só muda o runtime e o `/etc/hosts` dos
  workers, e o IP do broker coincide com o do Compose.

## Consequências
- Com o overlay, uma falha no kernel do anfitrião deixa de estar ao alcance direto do
  código que corre no worker; passa a ser preciso explorar também o gVisor.
- Não é garantia absoluta: o gVisor também tem falhas, e o egress continua a ser a
  barreira principal contra uso do worker para atacar terceiros.
- Só x86_64 está fixado. O nuclei com todos os templates fica mais lento; quem ativar o
  overlay deve medir a duração dos scans no seu anfitrião.
