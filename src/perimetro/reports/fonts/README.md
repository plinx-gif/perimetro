# Fontes dos relatórios PDF

Ficheiros copiados sem alterações do projeto original, num commit fixo. O
`perimetro.reports.ttf` recusa arrancar se o SHA-256 de algum deles mudar (ADR 0022 e
0032).

Todas vêm de github.com/IBM/plex, commit 2e90fe366fdc27c12682db13e5aa20ded3d90908
(`@ibm/plex-sans@2.0.0`), pasta `packages/<família>/fonts/complete/ttf/`.

| Ficheiro | Família | Uso | SHA-256 |
| --- | --- | --- | --- |
| IBMPlexSans-Regular.ttf | plex-sans | texto | b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6 |
| IBMPlexSans-SemiBold.ttf | plex-sans | ênfase | c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d |
| IBMPlexSerif-SemiBold.ttf | plex-serif | títulos e números | 857edeaaff0f3913f4dfaf6bc0e9c89ef73e475429cf63d6a3cb5d1022a213d5 |
| IBMPlexMono-Regular.ttf | plex-mono | CVE, IP, portas | 7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43 |

## Licença

As quatro fontes estão sob a SIL Open Font License 1.1 (`OFL-IBMPlex.txt`; o
`LICENSE.txt` de plex-sans, plex-serif e plex-mono é o mesmo ficheiro, byte a byte). A
OFL permite embutir as fontes em documentos e redistribuí-las com software, desde que
acompanhadas da licença. "Plex" é um nome de fonte reservado: por isso os ficheiros não
são alterados nem reduzidos a subconjuntos. O campo `fsType` das quatro é 0 (embutir
sem restrições).

Para as atualizar: descarregar do commit novo, confirmar a licença, atualizar os
SHA-256 aqui e em `ttf.PINNED`, e rever os PDF gerados.
