# ADR 0004: Scanners sem NET_RAW e sem socket Docker

- Estado: Aceite (14/12/2026)

## Contexto
Os contentores partilham o kernel do anfitrião: são uma camada de isolamento útil, mas
não equivalem a máquinas virtuais. Um contentor efémero por tarefa exigiria que o
Orquestrador tivesse o socket Docker, o que equivale a root no anfitrião.

## Decisão
- naabu em connect scan e Nmap com `-sT`: nenhum contentor precisa de capabilities.
- Contentores dos workers: utilizador 65532, `cap_drop: ALL`, `no-new-privileges`,
  raiz só de leitura, `tmpfs` com `noexec,nosuid,nodev`, seccomp e AppArmor por omissão,
  limites de CPU, memória e PID. Docker rootless quando o anfitrião o permitir.
- Nenhum componente monta o socket Docker. Os workers são recriados a cada N tarefas
  (o `tmpfs` garante um arranque limpo).
- O runner executa cada ferramenta sem shell, com ambiente vazio, diretório temporário
  privado, grupo de processos próprio e SIGKILL no timeout.

## Consequências
Scans mais lentos (connect scan). O isolamento por tarefa fica para a Fase 3, com
microVMs (Firecracker ou gVisor) e um lançador dedicado.
