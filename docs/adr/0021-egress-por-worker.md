# ADR 0021: Egress por worker e só IPv4 na zona de scan

- Estado: Aceite (15/12/2026). Altera o ponto 2 da ADR 0006.

## Contexto
Até aqui, o conjunto `allowed_v4` guardava só o IP do alvo. Enquanto um plano estava
ativo, qualquer contentor da bridge de scan chegava a esse IP: o worker de portas, o
de vulnerabilidades e até um contentor estranho que alguém ligasse à rede. Um worker
comprometido (por exemplo, o httpx a processar uma resposta maliciosa) podia correr
um varrimento de portas a um alvo que o plano só autorizava para uma sonda HTTP.

O IPv6 tinha o mesmo desenho, mas a bridge de scan não tem IPv6 configurado: o caminho
nunca foi exercitado nos testes reais.

## Decisão
1. Cada worker tem IP fixo na bridge de scan: worker-ports `.11` (nmap), worker-web
   `.12` (httpx) e worker-vuln `.13` (nuclei). Os endereços dinâmicos do Docker saem de
   `172.31.250.128/25`, por isso nenhum outro contentor recebe estes IP. O gateway fica
   fixo em `.1`.
2. O controlador de egress recebe o mapa ferramenta → IP (`PERIMETRO_WORKER_IPS`) e
   acrescenta pares `IP do worker . IP do alvo` a `allowed_v4`, um por ferramenta do
   alvo. Um alvo só com httpx abre caminho ao `.12` e a mais nenhum.
3. Anti-spoofing: o tráfego que sai da bridge só é aceite se a origem estiver em
   `workers_v4`. O resolver e o alvo do laboratório só respondem (ligações
   estabelecidas). Os workers não têm `CAP_NET_RAW` e não conseguem falsificar a origem.
4. A zona de scan passa a ser só IPv4: todo o IPv6 vindo da bridge é descartado e
   registado. Alvos IPv6 continuam no inventário, mas não abrem egress; o controlador
   regista-os como `ipv6_sem_rota`.
5. A revogação (kill switch) retira o IP do alvo para todos os workers, um par por
   lote: um par já expirado não impede a remoção dos restantes.
6. Os testes passam a correr a sonda dentro do worker em execução (`compose exec`).
   Um contentor criado com `compose run` teria outro IP e mediria outra coisa.

## Consequências
- Um worker comprometido só chega aos alvos das suas próprias ferramentas, e só
  durante a validade do plano. O teste de worker comprometido prova isto com um par
  concedido ao worker-vuln que o worker-ports não consegue usar, e com um contentor
  intruso que é descartado pela regra anti-spoofing (contadores no nftables).
- O IP de cada worker é configuração repetida em três sítios (Compose, conjunto
  `workers_v4` e variável do controlador). `tests/test_compose_policy.py` falha se
  divergirem.
- Escalar horizontalmente um papel (dois worker-web) exige mais IP fixos e novas
  entradas no mapa. Para o MVP chega um worker por papel.
- Sem IPv6, alvos só com AAAA ficam por analisar ativamente. Ativar IPv6 exige uma
  rede com IPv6, `workers_v6`, um conjunto de pares IPv6 e testes reais equivalentes.

## Risco residual
- Dentro do mesmo worker, todas as tarefas desse papel partilham a permissão: dois
  planos ativos ao mesmo tempo para o mesmo papel abrem os dois alvos ao mesmo
  contentor. O contentor por tarefa resolveria isto, mas foi rejeitado (ADR 0009:
  exigiria o socket Docker).
- A filtragem depende de `br_netfilter` ativo no anfitrião; o `host_prereqs.sh` falha
  fechado se não estiver.
