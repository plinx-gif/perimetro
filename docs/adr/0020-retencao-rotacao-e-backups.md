# ADR 0020: Retenção, rotação da KEK e backups cifrados

- Estado: Aceite (15/12/2026).

## Contexto
Uma plataforma EASM guarda as fraquezas confirmadas dos clientes. Guardar provas para
sempre aumenta o estrago de qualquer fuga. Uma KEK que nunca muda acumula risco. E um
backup é muitas vezes a cópia menos protegida dos dados.

## Decisão
1. Retenção (migração 0010):
   - a prova cifrada de um achado é apagada 90 dias depois de o achado ter sido visto
     pela última vez. O achado, o histórico e as diferenças entre scans ficam;
   - as entregas de alertas terminadas há mais de 90 dias são apagadas;
   - os resultados brutos dos workers nunca são guardados: o processador só grava o
     que extrai, truncado.

   Corre de hora a hora no orquestrador, através de `perimetro.apply_retention`
   (SECURITY DEFINER). As políticas RLS do dono só deixam tocar em provas com mais de
   30 dias: nem um parâmetro errado nem o próprio dono apagam provas recentes.
2. Rotação da KEK (`python -m perimetro.db.cli rotate-kek`): corre como
   `perimetro_owner`, a credencial de manutenção que só o db-init tem. Abre cada DEK
   com a KEK antiga e embrulha a mesma DEK com a nova, uma organização por transação,
   com a linha bloqueada. Pode ser interrompida e repetida. As provas não são
   recifradas, porque a DEK não muda. A aplicação continua sem poder alterar
   `tenant_keys`. Durante a transição, o processador aceita a KEK anterior
   (`PERIMETRO_KEK_PREVIOUS_FILE`) para as DEK ainda por rodar.
3. Backups (`deploy/scripts/backup.py`): o pg_dump corre no contentor do postgres e o
   fluxo é cifrado no anfitrião para uma chave pública X25519. O servidor consegue
   criar backups mas não os consegue ler: a chave privada vai para o cofre do operador.
   Formato STREAM: blocos AES-256-GCM de 1 MiB, com o número do bloco e a marca de
   último bloco no nonce e o cabeçalho no AAD. Blocos cortados, trocados, repetidos ou
   vindos de outro backup são recusados.
4. A reposição é feita sempre numa BD nova e é apagada se a decifra falhar a meio. O
   teste no laboratório e no CI (`deploy/tests/backup_restore.sh`) cobre:
   - criar o backup e confirmar que não há texto em claro;
   - recusar um backup adulterado;
   - repor e comparar contagens e somas de controlo de todas as tabelas;
   - confirmar a RLS forçada;
   - abrir as provas com a KEK no processador;
   - rodar a KEK na BD reposta e confirmar que a antiga deixa de abrir.

## Riscos residuais
- Um backup contém as DEK embrulhadas pela KEK em uso nesse dia. Depois de uma rotação,
  a KEK antiga tem de ser guardada enquanto houver backups dessa altura (90 dias).
  Destruir a KEK antiga torna esses backups ilegíveis quanto às provas, mas não quanto
  aos metadados.
- A retenção apaga a prova, mas a página de dados do PostgreSQL só é reescrita com o
  VACUUM; até lá, um acesso ao disco ainda pode encontrar o ciphertext (que continua
  cifrado com a DEK).
- O `audit_log` não tem prazo de retenção automático: é registo de segurança (ASVS
  V16) e cabe a cada instalação decidir o prazo.
- A chave privada de backup gerada pelo init_secrets.py fica em `secrets/` até o
  operador a tirar de lá. Enquanto lá estiver, quem tiver o servidor consegue ler os
  backups.
