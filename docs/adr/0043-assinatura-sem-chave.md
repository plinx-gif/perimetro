# ADR 0043: Assinatura das imagens sem chave (Sigstore), além da chave do projeto

- Estado: Aceite (17/12/2026).
- Complementa: ADR 0023 (a assinatura com chave mantém-se).

## Contexto
A ADR 0023 assinou as imagens com uma chave cosign própria e sem registo de
transparência, porque o repositório era privado e o nome não devia ir para o Rekor. O
repositório passou a público. A chave própria tem dois problemas: é um segredo que pode
ser roubado (está nos segredos do GitHub) e quem verifica tem de confiar que a
`cosign.pub` que tem é a certa.

## Decisão
1. O workflow de release faz uma segunda assinatura e um segundo atestado SBOM sem chave:
   o cosign pede um certificado de curta duração ao Fulcio com o token OIDC do próprio
   job (`id-token: write`, só nesse job) e regista a assinatura no Rekor
   (`deploy/release/sign_keyless.sh`). Não há segredo novo.
2. A identidade do certificado é exata:
   `https://github.com/plinx-gif/perimetro/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
   emissor `https://token.actions.githubusercontent.com`. A verificação
   (`verify_keyless.sh`) fixa os dois, sem expressões regulares, e nunca desliga o Rekor.
   Um workflow de outro ramo, de um fork ou de outra tag não passa.
3. O próprio workflow verifica as duas assinaturas antes de criar a Release; se a
   assinatura sem chave falhar, a Release não é criada.
4. A assinatura com chave continua (ADR 0023): serve para verificar sem rede e para as
   versões anteriores. A documentação recomenda a sem chave.

## Provas
- `tests/test_release_workflow.py`: token OIDC só no job da release, ordem dos passos
  (com chave, verificação, sem chave, verificação, Release), identidade exata e Rekor
  obrigatório.
- `deploy/tests/signing.sh` (CI): a verificação sem chave recusa uma imagem só assinada
  com chave e uma tag mal formada, e a assinatura sem chave recusa correr sem token
  OIDC. O caminho positivo só pode ser provado numa tag real: a primeira é a v1.3.0.

## Consequências
- A assinatura e a identidade do workflow ficam públicas no Rekor (é o objetivo).
- Para terceiros verificarem, os pacotes do GHCR têm de estar públicos (definição de
  cada pacote no GitHub, decisão do dono do repositório).
- Rodar a chave do projeto deixa de ser urgente em caso de suspeita: a assinatura sem
  chave continua válida e independente.
