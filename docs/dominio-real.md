# Perímetro com um domínio real e grátis

Um comando faz o teste todo contra um domínio teu, com DNS e email reais: cria os
registos no deSEC, prova o controlo do domínio ao Perímetro, faz um scan "antes",
corrige, faz um scan "depois" e guarda os relatórios.

```sh
sudo bash deploy/lab/tudo.sh DOMINIO
```

## O que precisas antes

1. **Um domínio grátis com o DNS no deSEC.** Os nomes `dedyn.io` do deSEC estão
   suspensos desde dezembro de 2026. O is-a.dev não serve: só aceita delegar (NS) para
   serviços SaaS e diz explicitamente que não aceita para o deSEC; sem delegação, cada
   alteração seria um PR revisto à mão (24 a 72 h). Alternativa que funciona:
   - Regista um nome no **DigitalPlat FreeDomain** (<https://dash.domain.digitalplat.org/>),
     por exemplo `perimetro-demo.dpdns.org`. É grátis (1 domínio por conta), mas pede
     nome, telefone e morada verdadeiros para o WHOIS.
   - Nos servidores de nomes (NS) do domínio, põe `ns1.desec.io` e `ns2.desec.org`.
2. **Conta deSEC** (<https://desec.io>): "Configure your own domain (Managed DNS)" com o
   domínio exato do passo 1. Depois, no painel do deSEC, cria um token de API com
   validade curta (1 dia chega). Não o guardes em ficheiro: o script pede-o.
3. **A VM Mint** do [mint.md](mint.md) com o repositório clonado. Se ainda não construíste
   as imagens, o script fá-lo (a primeira vez demora).

## Correr

```sh
cd ~/perimetro && git pull
sudo bash deploy/lab/tudo.sh perimetro-demo.dpdns.org
```

O script pede o token (não aparece no ecrã, só fica na memória do processo) e faz:

| Passo | O quê |
| --- | --- |
| 1 | Cria no deSEC o "antes": SPF `?all`, DMARC `p=none` e um CNAME esquecido (`antigo`) para um nome `.invalid`, que ninguém pode registar |
| 2 | Regista o domínio no Perímetro, publica o TXT `_perimetro-verify` e espera pela verificação |
| 3 | Espera 5,5 min (cache do resolver) e faz o scan "antes" |
| 4 | Corrige: SPF `-all`, DMARC `p=reject` com alinhamento estrito, CAA só para a Let's Encrypt e apaga o `antigo` |
| 5 | Espera outra vez e faz o scan "depois" |
| 6 | Mostra o que foi corrigido e guarda CSV e os dois PDF em `~/perimetro-resultados/<data>/antes` e `/depois` |

Demora uns 20 minutos, a maior parte em esperas de DNS.

O que deves ver: no "antes", `dns-spf-permissivo` (P2), `dns-dmarc-sem-protecao` (P3),
`dns-dmarc-sem-relatorios` (P4), `dns-caa-em-falta` (P4) e `dns-cname-pendente` (P3); se
o DigitalPlat não publicar o DS do deSEC, também `dns-dnssec-inativo`. Pode aparecer um
domínio parecido registado por outra pessoa: é de terceiros, não lhe toques. No
"depois", todos menos `dns-dmarc-sem-relatorios` (não tens caixa de email para os
relatórios DMARC) passam a "corrigido".

## Limites

- Só DNS e email. Sem alvo web, o scan acaba como "nenhum alvo autorizado", mas os
  achados do domínio ficam (é o comportamento previsto).
- Mesmo com um site, o Perímetro só faria port scan e nuclei a um IP cujo DNS reverso
  (PTR) aponte para o teu domínio: o TXT prova o DNS, não o IP.
- KEV e EPSS estão desligados no laboratório. O Have I Been Pwned precisa de uma chave
  paga e no projeto só é testado com um mock.

## Limpar

```sh
sudo bash deploy/lab/tudo.sh perimetro-demo.dpdns.org limpar   # apaga os registos no deSEC
sudo bash deploy/lab/pentest.sh down                          # para o laboratório
```

Depois, no deSEC, apaga o token e, se quiseres, o domínio e a conta. No DigitalPlat,
apaga o domínio se não o vais usar.

## Outros comandos

```sh
sudo env "PATH=$PWD/.venv/bin:$PATH" python3 -I deploy/tests/dominio_real.py registar DOMINIO   # TXT à mão
sudo env "PATH=$PWD/.venv/bin:$PATH" python3 -I deploy/tests/dominio_real.py scan DOMINIO www    # só um scan
```

## Como foi testado

No laboratório, com `example.com` e uma imitação local da API do deSEC: o percurso
completo (registos, verificação, dois scans, diferenças, CSV e PDF) e a limpeza. Não foi
testado contra o deSEC real nem com um domínio real.
