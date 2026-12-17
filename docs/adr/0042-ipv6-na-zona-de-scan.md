# ADR 0042: IPv6 na zona de scan, com egress por família

- Estado: Aceite (17/12/2026).
- Altera: ADR 0021 (a zona de scan deixa de ser só IPv4).

## Contexto
O planeador já resolvia A e AAAA e as ferramentas já sabiam falar IPv6 (`nmap -6`, URL
com `[ ]`), mas a bridge da zona de scan não tinha IPv6 e o nftables descartava a
família inteira. Um alvo só com AAAA ficava planeado e nunca testado, e um site com A e
AAAA só era visto por metade. Cada vez mais PME têm o site atrás de um fornecedor que
publica AAAA, e o que responde em IPv6 nem sempre é o mesmo servidor nem tem a mesma
firewall.

## Decisão
1. A bridge da zona de scan tem IPv6 com prefixo ULA fixo (`fd7a:5c2e:91b4:250::/64`,
   RFC 4193) e o mesmo esquema do IPv4: gateway em `::1`, IP fixos dos workers em
   `::11`, `::12` e `::13`, alvo do lab em `::100`, dinâmicos só na metade de cima do
   /64. A saída para a Internet usa o NAT66 do Docker, como o IPv4 usa o NAT44.
2. O controlador de egress recebe os IP IPv6 fixos em `PERIMETRO_WORKER_IPS6`, que tem de
   cobrir exatamente as mesmas ferramentas que `PERIMETRO_WORKER_IPS`. Um alvo IPv6 abre
   o par (IPv6 do worker, IPv6 do alvo) em `@allowed_v6`, na mesma transação `nft -f` que
   os pares IPv4 do plano. Nunca há pares com famílias misturadas. A revogação corta as
   duas famílias.
3. Sem `PERIMETRO_WORKER_IPS6`, o comportamento é o antigo: alvos IPv6 não abrem egress e
   ficam contados (`ipv6_sem_rota` no registo do egress). Serve a quem não tem IPv6 no
   anfitrião.
4. nftables: as mesmas camadas por família. `workers_v6` contra falsificação de origem,
   `blocked_v6` antes de qualquer accept, DNS só para o resolver fixado (em IPv4), e
   `@allowed_v6` por plano. A única exceção sem plano é a descoberta de vizinhos (NS e NA
   com hop limit 255, que nenhum router encaminha), sem a qual não existe IPv6 na bridge.
   Na entrada do anfitrião passa o mesmo NDP e mais nada. Sem RA, sem ICMPv6 genérico.
5. Laboratório: o mesmo alvo responde em IPv4 e IPv6 (socket duplo). O nome
   `alvo6.example.com` só tem AAAA, para provar o caminho IPv6 do princípio ao fim sem
   mudar o que o E2E da API espera de `alvo.example.com`.

## Provas
- `tests/test_scan_zone.py`: pares por família com o IP do worker certo, alvo só IPv6,
  revogação nas duas famílias, validação de `PERIMETRO_WORKER_IPS6`, e o lote carregado
  num nftables real (namespace descartável) com e sem IPv6.
- `tests/test_compose_policy.py`: IP fixos iguais no Compose, nos conjuntos `workers_v4`
  e `workers_v6` e no mapa do egress; ordem das regras por família; só NDP como exceção.
- `deploy/tests/lab_pipeline.py` (CI): scan real com nmap, httpx, nuclei e jsscan a
  `alvo6.example.com`, com o alvo inacessível antes do plano e depois da revogação.
- `deploy/tests/compromised_worker.sh` (CI, runc e runsc): a sonda tenta IPv6 público
  fora do plano, ULA, documentação, NAT64 para os metadados e o anfitrião em IPv6; o
  intruso com IP dinâmico tenta sair em IPv6 com um par autorizado para outro worker. As
  regras `blocked_v6` e `workers_v6` têm de mostrar pacotes descartados nos contadores.

## Consequências
- Quem instala precisa de IPv6 com rota no anfitrião para testar alvos IPv6 reais; sem
  isso, basta tirar `PERIMETRO_WORKER_IPS6` (ponto 3). O `ip6tables` do Docker tem de
  estar ligado (é o valor por omissão desde o Docker 27).
- O limite de 24 h por IP (ADR 0009) conta cada endereço IPv6 à parte. Um alvo com
  muitos AAAA no mesmo /64 continua limitado pelo teto de alvos por plano.
