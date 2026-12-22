# ADR 0008: Cifra de envelope por tenant para as provas dos achados

- Estado: Aceite (14/12/2026). A forma de mostrar uma prova no painel está na ADR 0053.

## Contexto
A revisão red team apontou que a base de dados de uma plataforma EASM é, em si, uma
lista de alvos: um dump entrega a um atacante as fraquezas confirmadas de todos os
clientes. A RLS protege contra erros da aplicação, não contra um dump nem contra uma
cópia de segurança roubada.

## Decisão
Cada organização tem uma DEK AES-256 aleatória, guardada em `perimetro.tenant_keys`
apenas embrulhada (AES-256-GCM) por uma KEK que vive fora da BD, num ficheiro 0600 do
serviço ou num gestor de segredos. As provas dos achados (`findings.evidence_enc`) são
cifradas com AES-256-GCM e um AAD que liga o ciphertext à organização, à coluna e à
linha. A DEK embrulhada está ligada à organização e ao `kek_id`.

Ficam em claro, por necessidade de pesquisa, ordenação e deduplicação: nomes de
anfitrião, IP, portas, CVE, prioridade e pontuação.

## Consequências
- Um dump ou backup sem a KEK não revela provas, pedidos nem respostas capturados.
- Quem tiver a KEK e a BD (por exemplo, com o anfitrião da API comprometido) lê tudo.
  A cifra reduz o impacto de fugas da BD; não substitui o endurecimento do anfitrião.
- Os metadados em claro continuam a indicar que ativos existem e a sua prioridade. A
  cifra de colunas pesquisáveis (cifra determinística ou índices cegos) fica para
  avaliação na fase 2.
- A rotação da KEK exige re-embrulhar as DEK (operação do papel de manutenção, fase 2).
