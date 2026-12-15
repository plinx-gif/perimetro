# Fontes dos relatórios PDF

Ficheiros copiados sem alterações dos projetos originais, num commit fixo. O
`perimetro.reports.ttf` recusa arrancar se o SHA-256 de algum deles mudar (ADR 0022).

| Ficheiro | Origem | SHA-256 |
| --- | --- | --- |
| IBMPlexSans-Regular.ttf | github.com/IBM/plex, commit 2e90fe366fdc27c12682db13e5aa20ded3d90908 (`@ibm/plex-sans@2.0.0`), `packages/plex-sans/fonts/complete/ttf/` | b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6 |
| IBMPlexSans-SemiBold.ttf | idem | c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d |
| JetBrainsMono-Regular.ttf | github.com/JetBrains/JetBrainsMono, tag v2.304 (commit cd5227bd1f61dff3bbd6c814ceaf7ffd95e947d9), `fonts/ttf/` | a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f |

## Licença

As três fontes estão sob a SIL Open Font License 1.1 (`OFL-IBMPlexSans.txt` e
`OFL-JetBrainsMono.txt`, copiadas dos mesmos commits). A OFL permite embutir as fontes
em documentos e redistribuí-las com software, desde que acompanhadas da licença.
"Plex" é um nome de fonte reservado: por isso os ficheiros não são alterados nem
reduzidos a subconjuntos. O campo `fsType` das três é 0 (embutir sem restrições).

Para as atualizar: descarregar do commit novo, confirmar a licença, atualizar os
SHA-256 aqui e em `ttf.PINNED`, e rever os PDF gerados.
