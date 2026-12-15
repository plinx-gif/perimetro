# ADR 0025: Fuzzing dos parsers e mensagens venenosas

- Estado: Aceite (15/12/2026).

## Contexto
Tudo o que os scanners devolvem é controlado por quem gere o alvo, e as mensagens das
filas podem vir de um worker comprometido. Os parsers tinham testes com exemplos
escritos à mão. O passo 3.2 juntou o Hypothesis, que gera entradas estruturadas e
aleatórias (XML do nmap, JSONL do httpx e do nuclei, mensagens das filas, ficheiros
TrueType corrompidos, texto hostil no CSV e no PDF).

Achados:

1. `decode()` das filas: JSON aninhado em profundidade (`[[[[...`) levantava
   RecursionError, que não é ValueError. Processador, worker e egress só tratavam
   ValueError: uma única mensagem derrubava o ciclo do serviço. Um worker comprometido
   podia assim parar o processamento de resultados.
2. Parsers do nuclei e do httpx: `severity` ou `tls_version` com uma lista ou um
   objeto davam TypeError (tipo não hashable no teste de pertença), com o mesmo efeito
   no processador.
3. Pela mesma razão, o feed KEV, as respostas do IdP no BFF e a confirmação do egress
   lida pelo orquestrador passam a tratar RecursionError e formas inesperadas.

## Decisão
1. `decode()` converte RecursionError em ValueError; os parsers verificam o tipo antes
   de qualquer teste de pertença.
2. Propriedade exigida e testada: cada parser termina com um resultado que respeita os
   invariantes (IP do plano, portas 1..65535, texto sem controlo nem bidi, tamanhos
   limitados, extraídos sempre truncados) ou com o erro do próprio parser. Nenhuma
   outra exceção.
3. CSV e PDF: com qualquer texto, o CSV mantém o número de colunas e nenhuma célula
   começa por um prefixo de fórmula; o PDF só tem os três grupos de operadores
   permitidos e nenhuma ação (/JavaScript, /OpenAction, /URI, /Launch).
4. `tests/test_fuzz_parsers.py` corre 200 exemplos por propriedade no pytest normal e
   1000 no passo de fuzzing do CI. Cada achado tem um teste de regressão explícito,
   porque o Hypothesis corre sem base de exemplos guardada.

## Consequências
- Os serviços da zona de scan e o processador deixam de poder ser parados por uma
  mensagem mal formada; o pior caso passa a ser "mensagem descartada" com aviso no log.
- O fuzzing por propriedades encontra falhas de robustez, não falhas lógicas que
  produzam resultados válidos mas errados.
