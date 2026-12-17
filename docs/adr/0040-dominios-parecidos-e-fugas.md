# ADR 0040: domínios parecidos e contas em fugas de dados

- Estado: Aceite (17/12/2026).

## Contexto
Dois dos ataques mais comuns a uma PME não passam pelos servidores dela: o phishing com
um domínio parecido (faturas falsas, pedidos de transferência) e o acesso com uma
palavra-passe que apareceu numa fuga de outro serviço. O Perímetro já verificava o DNS e
o email do próprio domínio (ADR 0034), mas não via nenhum dos dois.

## Decisão
1. Domínios parecidos, nas verificações de DNS de cada scan:
   - variações do domínio registável: outros sufixos (.pt, .com, .com.pt, .eu, ...),
     letra a menos, a mais ou trocada, tecla vizinha, caracteres que se confundem em
     ASCII (rn/m, vv/w, 0/o, 1/l) e hífen, até 200 nomes, sempre pela mesma ordem;
   - só consultas DNS pelo resolver fixado (NS e, se existir, MX), em paralelo. Nunca se
     faz uma ligação a um domínio encontrado: é de terceiros, fora do âmbito
     autorizado (regra da revisão red team);
   - achado do domínio `dns-parecido-com-email` (P2) ou `dns-parecido-registado` (P3),
     com o nome encontrado. Só se dão por desaparecidos quando todas as respostas foram
     conclusivas, como nas outras famílias de DNS;
   - ficam de fora os nomes IDN (homóglifos Unicode): multiplicariam as consultas para o
     mesmo tipo de achado.
2. Contas em fugas, no serviço intel, uma vez por dia, só com a chave do HIBP:
   - pesquisa por domínio da API v3 para cada domínio verificado. O HIBP só responde por
     domínios verificados na conta de quem pergunta, a mesma regra do Perímetro;
   - um achado por domínio, `fuga-credenciais`: P2 com palavras-passe numa fuga do
     último ano, P3 com palavras-passe mais antigas, P4 sem palavras-passe;
   - os endereços de email não são guardados (RGPD, minimização). O achado diz quantas
     contas, em que fugas e quando; a lista está no painel do HIBP;
   - a descarga usa as regras dos feeds (ADR 0033): IP fixado e público, sem
     redirecionamentos, teto de bytes, esquema estrito. A chave vai só no cabeçalho e
     nunca nas mensagens de erro;
   - a lista de domínios verificados vem de uma função SECURITY DEFINER só para o papel
     do intel. A política que a deixa ler os domínios só vale enquanto a função corre:
     fora dela, o dono continua sem ver domínios (teste de regressão).
3. Os dois tipos de achado entram no mapeamento ISO 27001 e NIS2 (ADR 0037) e nas ações
   do relatório executivo.

## Consequências
- Um domínio parecido que é da própria empresa (registo defensivo) aparece como achado
  até alguém decidir que é falso positivo ou risco aceite.
- Cada scan faz até ~400 consultas DNS a mais, em paralelo (16 de cada vez): em geral
  segundos, até perto de um minuto com um resolver lento.
- As contas em fugas não geram alerta imediato: entram no painel e no resumo mensal
  (ADR 0039). Um alerta próprio fica para depois, se fizer falta.
- Sem chave do HIBP, nada muda: o ficheiro do segredo existe vazio e o intel salta a
  consulta.
