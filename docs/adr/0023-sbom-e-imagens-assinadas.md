# ADR 0023: SBOM e imagens assinadas com chave própria

- Estado: Aceite (15/12/2026).

## Contexto
Quem instala o Perímetro precisa de saber o que corre nos contentores e de confirmar
que as imagens que descarrega são as que o CI construiu. O repositório é privado. A
assinatura sem chaves do Sigstore (keyless) grava num registo público (Rekor) o
certificado com o nome do repositório e do workflow, o que revelaria o projeto antes
de ser publicado. O Cláudio escolheu a chave própria.

## Decisão
1. SBOM CycloneDX 1.6 de cada imagem de produção (app, worker, egress, unbound,
   postgres, web), gerado pelo Syft num contentor fixado por digest, a partir de um
   `docker save` e sem acesso ao socket do Docker. O SBOM do painel vem do
   `package-lock.json` (`npm sbom`), com as dependências de desenvolvimento marcadas.
2. Cada SBOM é validado contra o esquema oficial (cyclonedx-cli, fixado por digest) e
   comparado com o que está fixado no repositório: todas as dependências do
   `runtime.lock` com a mesma versão na imagem app; httpx, nuclei e nmap na imagem
   worker; e as dependências de produção do painel exatamente iguais às do lockfile.
3. As imagens são assinadas pelo digest com cosign 3.1.6 (binário com SHA-256 fixo) e
   uma chave ECDSA P-256 do projeto. O signing-config não tem serviços: nada vai para o
   Rekor nem para a TSA públicos. O SBOM de cada imagem vai como atestado in-toto
   assinado (`--type cyclonedx`).
4. A chave privada (cifrada) e a palavra-passe ficam só nos segredos do GitHub
   Actions. A chave pública está em `deploy/release/cosign.pub`.
5. O workflow `release` corre só com uma tag `vX.Y.Z`. Recusa avançar se a tag não
   coincidir com as versões do `pyproject.toml` e do painel ou se faltarem as notas de
   versão. Publica no GHCR, assina, verifica com a chave pública do repositório e cria
   a Release com os SBOM, os digests, a chave pública e um SHA256SUMS.
6. Em cada push, o CI corre a mesma cadeia (`sign.sh` e `verify.sh`) num registo local
   e com uma chave descartável. Também prova que outra chave, uma imagem não assinada
   e um SBOM diferente do atestado são recusados.

## Consequências
- Verificação: `cosign verify --key cosign.pub --insecure-ignore-tlog=true IMAGEM@DIGEST`
  (passos em `docs/operacao.md`). O `--insecure-ignore-tlog` é esperado: não há
  registo de transparência, por decisão.
- Sem registo de transparência, uma assinatura feita com a chave roubada não deixa
  rasto público. Mitigação: a chave só existe cifrada nos segredos do GitHub, e a
  rotação consiste em gerar outro par, trocar `cosign.pub` e voltar a assinar.
- Quando o repositório for público, a assinatura passa a keyless (identidade do
  workflow no certificado e entrada no Rekor). A chave própria fica para as versões
  antigas.
- Os SBOM das imagens incluem os pacotes do sistema base (Ubuntu e Alpine). São
  grandes (até ~5 000 componentes), mas é o que corre de facto.
