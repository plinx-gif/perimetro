# ADR 0006: Egress em duas camadas

- Estado: Aceite (14/12/2026); ponto 2 alterado pela ADR 0021

## Contexto
Validar o destino na aplicação não chega: redirects HTTP, DNS rebinding, IPv6 e
endereços IPv4 embutidos em IPv6 contornam validações feitas antes da ligação.

## Decisão
1. Camada estática no kernel (`deploy/nftables/scan-egress.nft`): bloqueia todos os
   destinos não públicos em IPv4 e IPv6 e todo o DNS que não seja para o resolver fixado.
2. Camada dinâmica: um controlador de egress acrescenta aos conjuntos `allowed_v4` e
   `allowed_v6` os IP dos planos ativos, com expiração igual à do plano. Tudo o resto é
   recusado e registado. O controlador volta a recusar IP não globais, mesmo que o
   Orquestrador peça.
3. Resolver fixado: responde só aos nomes do plano ativo, com o IP fixado.

## Consequências
A verificação acontece no momento da ligação, no kernel, e não depende de cada
ferramenta respeitar regras. O controlador precisa de `CAP_NET_ADMIN` no anfitrião: é
um componente mínimo, sem escuta de rede, e é revisto como código crítico.
