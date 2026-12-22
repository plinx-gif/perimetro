# Instalação rápida

Objetivo: do servidor vazio ao primeiro relatório em menos de 30 minutos (ADR 0044).

## Antes de começar

- Um servidor Linux com Docker 24 ou mais recente e o plugin Compose v2, nftables e
  Python 3. Para uma PME chegam 4 vCPU e 8 GB de memória (o Keycloak usa cerca de 1 GB).
- Um nome para o painel, por exemplo `perimetro.empresa.pt`, com um registo A (e AAAA, se
  tiver IPv6) a apontar para o servidor, e as portas 80 e 443 abertas à Internet. O
  certificado sai do Let's Encrypt no primeiro arranque.
- Acesso ao DNS do domínio que vai analisar: o Perímetro só analisa domínios cuja posse
  está provada com um registo TXT.

## Um comando

```bash
git clone https://github.com/plinx-gif/perimetro && cd perimetro
sudo deploy/scripts/instalar.sh --site perimetro.empresa.pt --email ti@empresa.pt
```

O instalador mostra o tempo de cada passo. No fim imprime o endereço do painel, o
utilizador (o email indicado) e uma palavra-passe temporária, que só aparece dessa vez.

| Passo | O que faz | Tempo típico |
| --- | --- | --- |
| 1 | Verifica o anfitrião: root, Docker, Compose, nftables, portas 80 e 443 | segundos |
| 2 | Rede da zona de scan (br_netfilter, nftables) e segredos, um por serviço | segundos |
| 3 | Identidade: realm do Keycloak com OTP obrigatório, ou IdP externo | segundos |
| 4 | Constrói as imagens e arranca tudo | 5 a 10 min |
| 5 | Cria a organização e o primeiro administrador | segundos |

Depois, no painel, a "Visão geral" guia o primeiro scan:

1. registar o domínio;
2. publicar o registo TXT que o painel mostra (o painel verifica sozinho de 15 em 15
   segundos; a propagação costuma levar 1 a 15 minutos, conforme o fornecedor de DNS);
3. começar o scan (por omissão, o domínio e o www);
4. descarregar o relatório executivo em PDF quando o scan acabar.

## Primeiro login

O Keycloak pede uma palavra-passe nova (12 caracteres no mínimo) e a configuração de uma
aplicação de autenticação (Google Authenticator, Microsoft Authenticator, FreeOTP,
Aegis). Nesse primeiro login o código acabado de configurar ainda não conta como segundo
fator, por isso o painel pede para entrar outra vez, já com o código. É de propósito: o
Perímetro nunca aceita uma sessão sem MFA.

## Mais pessoas

```bash
sudo deploy/scripts/novo_utilizador.sh ana@empresa.pt analyst   # viewer, analyst ou admin
```

Cria a conta com palavra-passe temporária (envie-a por um canal à parte) e OTP
obrigatório, e dá o papel na organização.

Se a instalação foi feita com uma versão anterior à v1.5.1, corra uma vez
`sudo deploy/scripts/atualizar_idp.sh` depois de atualizar. Sem isso, o Keycloak responde 401
ao `novo_utilizador.sh`; os logins não são afetados.

## O que fica de fora do modo simples

- A KEK que protege as provas fica num ficheiro (`secrets/kek.b64`), lido só pelo
  processador. Quem copiar o disco inteiro do servidor leva a KEK e a base de dados
  juntas. Quando isso deixar de ser aceitável, passe a KEK para um KMS (OpenBao ou Vault)
  com `db.cli migrate-kms`, sem reescrever provas: ver [operacao.md](operacao.md).
- A consola de administração do Keycloak não é publicada. A gestão de contas faz-se pelo
  `novo_utilizador.sh` ou, para o resto, com `kcadm.sh` dentro do contentor `idp`.
- Faça backups (ver [operacao.md](operacao.md)) e guarde a chave privada dos backups
  fora do servidor, como o `init_secrets.py` indica.

## Já tenho um IdP

```bash
sudo deploy/scripts/instalar.sh --site perimetro.empresa.pt --email ti@empresa.pt \
  --idp-externo --issuer https://idp.empresa.pt/realms/perimetro --admin-sub <sub>
```

O cliente do painel configura-se como em [idp.md](idp.md). Substitua
`secrets/oidc_client_secret.txt` pelo segredo do cliente antes do passo 4, ou corra o
instalador outra vez depois de o substituir.
