# ADR 0003: Autorização por ativo em três estados

- Estado: Aceite (14/12/2026)

## Contexto
O registo TXT prova o controlo do DNS de um domínio, não a propriedade dos IP para onde
esse domínio aponta. Um atacante pode verificar o próprio domínio e apontá-lo para uma
vítima; um cliente legítimo pode ter subdomínios em CDN, SaaS ou hosting partilhado.

## Decisão
`netpolicy.decide` (Asset Authorization Engine) atribui a cada par (hostname, IP):
`NONE` (fora do âmbito, excluído ou IP não público), `PASSIVE` (domínio verificado sem
prova sobre o IP, ou infraestrutura partilhada) ou `ACTIVE` (bloco declarado e validado,
ou PTR confirmado nos dois sentidos dentro do âmbito). A infraestrutura partilhada
prevalece sobre as declarações do cliente.

## Consequências
Menos cobertura ativa por omissão, em troca de não se testar infraestrutura de
terceiros. Os blocos declarados têm de ser públicos e no máximo /16 (IPv4) ou /32 (IPv6).
