# ADR 0050: Fila durável no broker e break-glass da KEK com Shamir

- Estado: Aceite (17/12/2026).

## Contexto
A revisão externa (docs/projeto/revisao-externa-v1.4.md) apontou dois pontos de falha de
operação:
- os consumidores retiravam as mensagens com BLPOP. Um worker ou o processador que
  morresse a meio (OOM, reinício, atualização) perdia a mensagem, e o scan ficava parado
  até o orquestrador o dar como falhado, 3 h depois. Com a BD em baixo mais tempo do que
  as 3 tentativas do processador, o resultado também se perdia;
- a KEK local era um único ficheiro. Sem um procedimento de recuperação, perder o
  anfitrião e o cofre era perder as provas e os backups.

## Decisão
1. Fila durável (`core/reliable.py`): BLMOVE da fila para
   `perimetro:em-curso:<fila>:<consumidor>`, LREM depois de tratada. No arranque, o
   consumidor trata primeiro o que lá ficou. Entrega "pelo menos uma vez":
   - processador: um passo repetido é rejeitado (`scan_steps` UNIQUE); com a BD ou o
     KMS indisponíveis devolve a mensagem à cabeça da fila (LMOVE, atómico) e espera
     30 s, em vez de a perder;
   - worker: o nonce do passo passa a guardar o nome do consumidor. Ao retomar uma
     mensagem da sua lista em curso, o worker aceita o nonce que ele próprio reclamou;
     qualquer outro (outro consumidor, a mesma mensagem reenviada à fila) continua a dar
     replay. O resultado é enviado antes do LREM.
2. ACL do broker:
   - as listas em curso ficam fora de `perimetro:q:*`, onde o orquestrador escreve;
   - cada worker só tem RPUSH num seletor para `perimetro:results`; nem ele consegue
     meter mensagens na sua lista em curso a não ser por BLMOVE da sua fila;
   - o processador tem LMOVE (para devolver) mas não RPUSH: não fabrica resultados;
   - BLPOP deixa de estar disponível aos workers e ao processador.
3. O egress mantém BLPOP: o orquestrador espera 30 s pela confirmação e, sem ela, falha
   o scan e revoga o plano. Uma confirmação tardia depois de um reinício abriria o
   egress sem passos para correr; falhar fechado é o comportamento certo.
4. Break-glass da KEK (`core/shamir.py`): Shamir em GF(2^8), N até 16 partes, mínimo K
   entre 2 e N. Coeficientes de `secrets`. Cada parte tem K, índice, impressão da KEK
   (8 hex de SHA-256 com prefixo de domínio) e um código de verificação para erros de
   cópia. A reconstrução recusa partes de conjuntos diferentes ou repetidas e confirma
   a impressão antes de escrever a chave, que vai direta para um ficheiro novo com 0400
   e nunca para o terminal. Procedimento, distribuição e ensaio anual em
   docs/operacao.md. Com a KEK no KMS, o equivalente é o `init` do OpenBao com partilha
   das chaves de abertura.

## Consequências
- Um scan interrompido por um reinício continua sozinho; o limite de 3 h fica para
  casos reais (plano expirado, worker que não volta).
- Com várias réplicas do mesmo papel, cada uma precisa de `PERIMETRO_CONSUMER` próprio.
- Testes: contra um redis-server real com a ACL de produção, um worker morre a meio do
  nmap, o seguinte retoma o passo e entrega o resultado, e o mesmo passo reenviado a
  outro consumidor é recusado. Shamir: todos os subconjuntos de K, K-1 a falhar,
  uniformidade com uma parte, erros de cópia e ensaio completo pela linha de comandos
  até a KEK abrir como o processador a abre.
- A impressão de 32 bits nas partes revela 32 bits de um hash da KEK: irrelevante para
  uma chave aleatória de 256 bits, e permite saber se a reconstrução está certa.
