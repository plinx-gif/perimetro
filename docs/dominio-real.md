# Perímetro com um domínio real e grátis

Guia para testar o Perímetro v1.3.0 contra um domínio teu, de verdade, sem gastar
dinheiro. No fim tens dois scans (antes e depois de corrigir), relatórios PDF e CSV com
achados reais e tudo apagado.

Escrito a 17/12/2026 a partir da documentação atual do deSEC e do GitHub Pages e do
código do Perímetro (`main`, v1.3.0). Ainda ninguém fez este percurso ponta a ponta com um
domínio real: se algum passo falhar, vê a secção 8.

## Os teus passos (o resto já está feito)

Já preparado: o site de teste no ramo `gh-pages` do repositório, com o domínio
`www.perimetro-demo-4821.dedyn.io`, e o script `deploy/tests/dominio_real.py`, que regista
o domínio no Perímetro, espera pelo TXT, verifica, faz o scan e guarda os relatórios.
Nenhum token passa pelo chat: os registos DNS colas tu no painel do deSEC.

1. **deSEC.** Em <https://desec.io>, regista uma conta do tipo DynDNS com o nome
   `perimetro-demo-4821.dedyn.io` (email e captcha). Se o nome estiver ocupado, escolhe
   outro e diz-me qual: mudo o ramo `gh-pages` e os exemplos. Não uses o "update" de
   DynDNS (põe o IP da tua casa no registo A).
2. **GitHub, verificar o domínio.** Foto do perfil, Settings, Pages, Add a domain,
   `perimetro-demo-4821.dedyn.io`. Copia o TXT que o GitHub mostra para o deSEC (tabela
   do passo 3, linha 1) e carrega em Verify.
3. **deSEC, registos do "antes".** No domínio, Add record set, um de cada vez, com TTL
   3600. Escreve os TXT sem aspas; se o painel recusar, põe o valor entre aspas.

   | # | Tipo | Subnome | Valor |
   | --- | --- | --- | --- |
   | 1 | TXT | `_github-pages-challenge-plinx-gif` | o valor que o GitHub mostrou |
   | 2 | TXT | (vazio) | `v=spf1 ?all` |
   | 3 | TXT | `_dmarc` | `v=DMARC1; p=none` |
   | 4 | CNAME | `antigo` | `app-desligada.exemplo.invalid.` |
   | 5 | CNAME | `www` | `plinx-gif.github.io.` |

   Faz a linha 5 só depois do passo 4.
4. **GitHub Pages.** No repositório `perimetro`: Settings, Pages, Deploy from a branch,
   `gh-pages` e `/ (root)`, Save. Confirma que "Custom domain" mostra
   `www.perimetro-demo-4821.dedyn.io` (o ficheiro CNAME do ramo preenche-o; se estiver
   vazio, escreve-o). Agora a linha 5 do passo 3. Quando o certificado estiver pronto,
   liga Enforce HTTPS.
5. **VM Mint.**

   ```sh
   cd ~/perimetro && git fetch origin && git switch --detach origin/claude/project-thread-a296k2
   . .venv/bin/activate
   docker compose -f deploy/compose.yaml -f deploy/lab/compose.lab.yaml build
   sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up
   sudo env "PATH=$PATH" python3 -I deploy/tests/dominio_real.py registar perimetro-demo-4821.dedyn.io
   ```

   O script mostra um TXT (subnome `_perimetro-verify`): cola-o no deSEC. Ele deteta-o
   sozinho e verifica. Depois:

   ```sh
   sudo env "PATH=$PATH" python3 -I deploy/tests/dominio_real.py scan perimetro-demo-4821.dedyn.io
   ```

   Mostra os achados e guarda o CSV e os dois PDF em `~/perimetro-resultados/`.
6. **"Depois".** No deSEC: TXT do apex passa a `v=spf1 -all`; `_dmarc` passa a
   `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s`; novo CAA no apex
   `0 issue "letsencrypt.org"`; apaga o `antigo`. Corre outra vez o `scan`: a lista
   "Desde o scan anterior" deve mostrar os corrigidos. Para limpar, secção 7.

Manda-me a saída dos dois `scan` (ou os PDF) e eu leio-os contigo.

As secções seguintes explicam o porquê e têm a versão por API.

## 0. Antes de começar: o que vais e não vais ver

| Peça | Como fica | Porquê |
| --- | --- | --- |
| Verificação TXT | Real, igual a produção | O deSEC publica o TXT na Internet |
| SPF, DMARC, CAA, DNSSEC, CNAME pendentes | Reais | O orquestrador lê o DNS público em cada scan |
| Domínios parecidos | Reais (só DNS) | Pode aparecer outro `*.dedyn.io` parecido com o teu: é de outra pessoa, não lhe toques |
| Web (TLS, cabeçalhos, CDN/WAF) | Real, mas só **passivo** (httpx) | Ver abaixo |
| nmap, nuclei e jsscan | **Não correm** | Ver abaixo |
| KEV e EPSS | Desligados | O laboratório arranca o intel em modo offline |
| Have I Been Pwned | Não corre | A API do HIBP é paga e exige verificar o domínio no painel do HIBP. No Perímetro, o HIBP só é testado com um mock nos testes unitários; no laboratório a chave fica vazia e a consulta é saltada |

**Porque é que o scan à web é só passivo.** O TXT prova que controlas o DNS, não o IP. O
Perímetro só faz port scan e nuclei a um IP cujo DNS reverso (PTR) aponte para dentro do
teu domínio, confirmado nos dois sentidos (`src/perimetro/core/netpolicy.py`). O GitHub
Pages é infraestrutura partilhada (`github.io` está na lista de CNAME partilhados) e numa
VM grátis não controlas o PTR. Resultado: o alvo fica em PASSIVE e só leva um pedido
HTTP/TLS. Isto é o desenho a funcionar, e é uma boa frase para o LinkedIn: "a ferramenta
recusou-se a fazer port scan a um IP que eu não provei ser meu".

### Que serviço de domínio grátis usar

| Serviço | Tempo até funcionar | Registos | API | Veredicto |
| --- | --- | --- | --- | --- |
| **deSEC (`dedyn.io`)** | Imediato, depois de confirmares o email | Todos os habituais (A, AAAA, CNAME, TXT, CAA, MX...) e DNSSEC automático | Sim, com token | **Usar este** |
| is-a.dev | Cada alteração é um PR revisto por voluntários (horas) | A, AAAA, CNAME, MX, TXT, NS | Não | Lento: o TXT de verificação, a correção do SPF e a limpeza seriam 3 PR |
| eu.org | Pedido revisto à mão, pode levar semanas | Precisas do teu próprio DNS | Não | Não serve |

O `dedyn.io` está na Public Suffix List, por isso o Perímetro aceita `NOME.dedyn.io` como
domínio registável (confirmado com a mesma biblioteca que o código usa).

## 1. deSEC: conta, domínio e token

Regras do deSEC: só podes ter **um** domínio `dedyn.io` por conta, e só nomes diretos
(`NOME.dedyn.io`; os subnomes são registos dentro dele).

1. Abre <https://desec.io>, escolhe registar uma conta e, quando perguntar, pede um nome
   `dedyn.io` (DynDNS). Escolhe um nome sem dados pessoais, por exemplo
   `perimetro-demo-4821.dedyn.io`: os nomes ficam públicos (e os certificados TLS vão
   parar aos registos públicos de Certificate Transparency).
2. Resolve o captcha, confirma o email (o link dura 12 horas) e define a palavra-passe.
   Se o nome já estiver ocupado, o deSEC apaga a conta e tens de recomeçar com outro.
3. **Não uses o "update" de DynDNS** (`update.dedyn.io`): põe no registo A o IP de quem
   o chama, ou seja, a tua casa.
4. No painel do deSEC, cria um token de API (gestão de tokens) com validade curta, por
   exemplo 1 dia. Copia-o já: só é mostrado uma vez.

Na VM Mint, guarda o domínio e o token só na sessão do terminal (não ficam no histórico):

```sh
export D=perimetro-demo-4821.dedyn.io      # o teu nome
read -rs DESEC_TOKEN && export DESEC_TOKEN  # cola o token e carrega Enter

desec() {
  curl -sS --fail-with-body -H "Authorization: Token $DESEC_TOKEN" \
       -H "Content-Type: application/json" "$@"
}
RRSETS="https://desec.io/api/v1/domains/$D/rrsets/"

desec "$RRSETS" | python3 -m json.tool    # lista os registos atuais
```

Todos os passos seguintes usam um `PATCH` em lote: cria o que falta, altera o que existe
e apaga o que tiver `"records": []`. É atómico (ou entra tudo, ou nada). Regras do
deSEC que contam aqui: o apex é `"subname": ""`, o valor de um TXT leva aspas dentro da
string JSON e um CNAME termina em ponto. Se o deSEC recusar o TTL por ser baixo, a
resposta diz o mínimo do teu domínio; usa esse.

Preferes o browser? Tudo o que está abaixo também se faz no painel do deSEC: abre o
domínio, acrescenta um "record set" com o tipo, o subnome, o TTL e o valor.

## 2. Um alvo web grátis (opcional)

Sem alvo web, o scan corre na mesma: as verificações de DNS e email correm sempre, mesmo
quando nenhum nome tem IP (o scan acaba como "sem alvos", mas os achados do domínio
ficam).

### Opção A (recomendada): GitHub Pages, sem cartão

Grátis para repositórios públicos, com TLS da Let's Encrypt. Não controlas os cabeçalhos
HTTP, por isso os achados web não mudam do primeiro para o segundo scan.

A ordem importa: verificar o domínio no GitHub **antes** de criar o CNAME, senão outra
conta do GitHub pode, em teoria, servir páginas no teu nome.

1. GitHub, foto do perfil, **Settings** (do perfil, não do repositório), **Pages**, **Add
   a domain**, escreve `$D`. O GitHub mostra um TXT com o nome
   `_github-pages-challenge-plinx-gif.$D`. Publica-o (troca `VALOR` pelo que o GitHub
   mostrar):

   ```sh
   desec -X PATCH "$RRSETS" --data @- <<EOF
   [{"subname": "_github-pages-challenge-plinx-gif", "type": "TXT", "ttl": 3600,
     "records": ["\"VALOR\""]}]
   EOF
   ```

   Espera um minuto e carrega em **Verify**. A verificação protege `$D` e os subnomes
   diretos (`www.$D`).
2. O site já está no ramo `gh-pages` do repositório `perimetro` (um `index.html`, o
   ficheiro `CNAME` com `www.$D` e `.nojekyll`).
3. No repositório: **Settings**, **Pages**, "Deploy from a branch", `gh-pages` e
   `/ (root)`. Confirma o "Custom domain" `www.$D`.
4. Só agora o CNAME:

   ```sh
   desec -X PATCH "$RRSETS" --data @- <<EOF
   [{"subname": "www", "type": "CNAME", "ttl": 3600, "records": ["plinx-gif.github.io."]}]
   EOF
   ```

5. Quando o GitHub mostrar o certificado pronto, liga **Enforce HTTPS** (pode demorar).

### Opção B: VM Oracle Cloud Always Free com Caddy

Dá-te controlo total sobre TLS e cabeçalhos, e assim o segundo scan mostra achados web
"corrigidos". **Aviso:** o registo na Oracle pede um cartão de crédito para verificar a
identidade. A Oracle diz que só faz uma retenção temporária, sem cobrança, e que não
aceita cartões virtuais nem pré-pagos. Se não quiseres dar o cartão, fica-te pela opção A.

1. Cria uma instância Always Free (Ampere A1 ou AMD Micro) com Ubuntu 24.04. Na Security
   List da VCN, abre TCP 80 e 443 a `0.0.0.0/0` e deixa o SSH só para o teu IP.
2. As imagens Ubuntu da Oracle trazem regras iptables que recusam tudo exceto SSH. Na VM:

   ```sh
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 80 -j ACCEPT
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 443 -j ACCEPT
   sudo netfilter-persistent save
   sudo apt update && sudo apt install -y caddy     # pacote do Ubuntu (universe)
   sudo mkdir -p /var/www/alvo && echo '<h1>Alvo do Perímetro</h1>' | sudo tee /var/www/alvo/index.html
   ```

3. Na Mint, aponta `alvo.$D` para o IP público da VM:

   ```sh
   desec -X PATCH "$RRSETS" --data @- <<EOF
   [{"subname": "alvo", "type": "A", "ttl": 3600, "records": ["IP_PUBLICO_DA_VM"]}]
   EOF
   ```

4. Na VM, `/etc/caddy/Caddyfile` para o primeiro scan (sem cabeçalhos de segurança, de
   propósito):

   ```
   alvo.perimetro-demo-4821.dedyn.io {
       root * /var/www/alvo
       file_server
   }
   ```

   `sudo systemctl reload caddy`. O Caddy pede o certificado à Let's Encrypt sozinho;
   confirma com `curl -I https://alvo.$D` na Mint.

## 3. DNS mal configurado de propósito (o "antes")

Um domínio que não envia email deve dizer isso no SPF e no DMARC. Aqui começas com uma
configuração fraca, para o Perímetro ter o que apontar. Uso `?all` em vez de `+all`:
também é marcado como permissivo, mas não autoriza ativamente terceiros a enviar email
no teu nome enquanto o teste dura.

```sh
desec -X PATCH "$RRSETS" --data @- <<'EOF'
[
  {"subname": "", "type": "TXT", "ttl": 3600, "records": ["\"v=spf1 ?all\""]},
  {"subname": "_dmarc", "type": "TXT", "ttl": 3600, "records": ["\"v=DMARC1; p=none\""]},
  {"subname": "antigo", "type": "CNAME", "ttl": 3600, "records": ["app-desligada.exemplo.invalid."]}
]
EOF
```

O `antigo` simula um CNAME esquecido. Aponta para `.invalid` (reservado, RFC 2606):
ninguém o pode registar, por isso não há risco real de alguém tomar o subdomínio. Se o
deSEC recusar este CNAME, salta-o.

O que o Perímetro deve encontrar (regras em `src/perimetro/dnscheck/checks.py`):

| Regra | Prioridade | Causa |
| --- | --- | --- |
| `dns-spf-permissivo` | P2 | `?all` |
| `dns-dmarc-sem-protecao` | P3 | `p=none` |
| `dns-dmarc-sem-relatorios` | P4 | sem `rua=` |
| `dns-caa-em-falta` | P4 | não há CAA |
| `dns-cname-pendente` | P3 | `antigo` aponta para um nome que não existe |

O DNSSEC não deve aparecer: o deSEC assina a zona e publica o DS no `dedyn.io`
automaticamente. Sem MX, o DKIM e o MTA-STS não são avaliados.

## 4. Registar e verificar o domínio no Perímetro

Usa o laboratório da VM Mint (`docs/mint.md`, secção 7, imagens já construídas). O
laboratório traz um IdP de teste e contas prontas, mas o resolver faz recursão real à
Internet, por isso domínios reais resolvem. O Perímetro corre como "Pentest A", com o
utilizador `admin-a`.

```sh
cd ~/perimetro && git pull       # garante a v1.3.0
. .venv/bin/activate
docker compose -f deploy/compose.yaml -f deploy/lab/compose.lab.yaml build   # só se o pull trouxe mudanças
sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up
```

1. Abre `https://perimetro.lab.invalid/` (CA do laboratório importada no browser, como no
   `docs/pentest.md`). Entras como `admin-a`.
2. **Domínios**, "Novo domínio": escreve `perimetro-demo-4821.dedyn.io` e **Registar**.
3. A tabela mostra o registo a publicar, na forma:

   ```
   _perimetro-verify.perimetro-demo-4821.dedyn.io TXT "perimetro-verify=<token>"
   ```

   O nome é sempre `_perimetro-verify.` seguido do domínio, e o valor é
   `perimetro-verify=` seguido de um token aleatório de 43 caracteres, único para esta
   organização (`src/perimetro/core/verification.py`). O valor tem de coincidir **por
   inteiro**, sem espaços nem aspas a mais.
4. Publica-o (troca `TOKEN` pelo que o painel mostra):

   ```sh
   desec -X PATCH "$RRSETS" --data @- <<EOF
   [{"subname": "_perimetro-verify", "type": "TXT", "ttl": 3600,
     "records": ["\"perimetro-verify=TOKEN\""]}]
   EOF
   dig +short TXT _perimetro-verify.$D @ns1.desec.io    # tem de mostrar o valor
   ```

5. No painel, **Verificar**. Se disser que falta, espera 5 minutos e tenta outra vez: o
   resolver do Perímetro pode ter guardado a resposta "não existe" (a cache dura no
   máximo 300 s).

**Não apagues este TXT** enquanto quiseres fazer scans: o orquestrador volta a
consultá-lo antes de cada plano e recusa o scan se tiver desaparecido.

Pela API, em vez do painel:

```sh
ORG=$(python3 -c 'import json; print(json.load(open("secrets/lab/pentest.json"))["org_a"])')
T=$(sudo env "PATH=$PATH" bash deploy/lab/pentest.sh token admin-a)   # dura 10 minutos
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d "{\"name\": \"$D\"}" http://127.0.0.1:8000/v1/orgs/$ORG/domains
# devolve id, txt_record_name e txt_record_value; depois de publicar o TXT:
curl -s -X POST -H "Authorization: Bearer $T" \
  http://127.0.0.1:8000/v1/orgs/$ORG/domains/<id>/verify
```

## 5. Primeiro scan e relatórios

1. **Scans**: escolhe o domínio e, em "Nomes a analisar", põe um por linha:

   ```
   www.perimetro-demo-4821.dedyn.io
   alvo.perimetro-demo-4821.dedyn.io
   antigo.perimetro-demo-4821.dedyn.io
   ```

   (só os que criaste). "Repetir": não.
2. Espera que o estado passe a concluído (minutos). Para seguir em direto:
   `docker compose -f deploy/compose.yaml -f deploy/lab/compose.lab.yaml logs -f orchestrator worker-web`.
   Os alvos web ficam em PASSIVE ("CNAME para infraestrutura partilhada" no GitHub
   Pages, "IP sem prova de propriedade" na VM): só o httpx lhes toca.
3. **Achados**: lê cada um. Os do DNS aparecem sem serviço associado, ligados ao
   domínio; os web trazem TLS e cabeçalhos em falta e, no GitHub Pages, o CDN (Fastly)
   detetado.
4. Exporta o **CSV**, o **relatório técnico** e o **relatório executivo** (PDF). O
   executivo tem a secção ISO 27001:2022 e NIS2: confirma que os achados de email estão
   ligados aos controlos certos.

Se a VM Mint não tiver IPv6, os endereços IPv6 do GitHub Pages aparecem no registo do
egress como `ipv6_sem_rota`. É esperado; os IPv4 são analisados.

## 6. Corrigir e provar que ficou corrigido (o "depois")

```sh
desec -X PATCH "$RRSETS" --data @- <<'EOF'
[
  {"subname": "", "type": "TXT", "ttl": 3600, "records": ["\"v=spf1 -all\""]},
  {"subname": "_dmarc", "type": "TXT", "ttl": 3600,
   "records": ["\"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s\""]},
  {"subname": "", "type": "CAA", "ttl": 3600, "records": ["0 issue \"letsencrypt.org\""]},
  {"subname": "antigo", "type": "CNAME", "records": []}
]
EOF
```

O CAA só autoriza a Let's Encrypt, que é a CA usada pelo GitHub Pages e pelo Caddy. Se
um dia usares outra CA, acrescenta-a aqui antes, senão o certificado deixa de renovar.

Opção B: acrescenta os cabeçalhos no Caddyfile e faz `sudo systemctl reload caddy`:

```
alvo.perimetro-demo-4821.dedyn.io {
    root * /var/www/alvo
    file_server
    header {
        Strict-Transport-Security "max-age=31536000"
        Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        Permissions-Policy "camera=(), microphone=(), geolocation=()"
        -Server
    }
}
```

Corre um segundo scan com os mesmos nomes (tira o `antigo`, que já não existe). Em
**Scans**, abre as diferenças: os achados de SPF, DMARC (proteção), CAA e CNAME devem
passar a "corrigido". O `dns-dmarc-sem-relatorios` fica, porque não tens uma caixa de
email para receber relatórios DMARC; é um P4 que aceitas e podes explicá-lo assim no
relatório. Exporta outra vez o PDF executivo: o par antes/depois é o material para o
LinkedIn (tapa o token TXT nas capturas, embora sozinho não dê acesso a nada).

## 7. Limpar tudo

Pela ordem, para nunca ficar um nome a apontar para nada:

1. Perímetro: `sudo env "PATH=$PATH" bash deploy/lab/pentest.sh down` (apaga os volumes
   do laboratório, incluindo o domínio e os achados).
2. DNS: apaga todos os registos que criaste.

   ```sh
   desec -X PATCH "$RRSETS" --data @- <<'EOF'
   [
     {"subname": "www", "type": "CNAME", "records": []},
     {"subname": "alvo", "type": "A", "records": []},
     {"subname": "_perimetro-verify", "type": "TXT", "records": []},
     {"subname": "_github-pages-challenge-plinx-gif", "type": "TXT", "records": []},
     {"subname": "", "type": "TXT", "records": []},
     {"subname": "", "type": "CAA", "records": []},
     {"subname": "_dmarc", "type": "TXT", "records": []}
   ]
   EOF
   ```

   (Se algum não existir e o deSEC recusar o lote, tira-o da lista: o lote é atómico.)
3. GitHub: no repositório, **Settings**, **Pages**, remove o domínio e desliga o Pages;
   apaga o repositório se quiseres. No perfil, **Settings**, **Pages**, remove o domínio
   verificado.
4. Oracle (se usaste): termina a instância com "delete boot volume". Se não a vais
   usar mais, cancela a conta para não ficar parada e esquecida.
5. deSEC: apaga o domínio no painel e depois a conta (o deSEC só apaga a conta sem
   domínios e pede confirmação por email). Antes disso, apaga o token de API.
6. Terminal: `unset DESEC_TOKEN T`.

## 8. Resolução de problemas

| Sintoma | Causa provável | O que fazer |
| --- | --- | --- |
| deSEC responde 400 ao criar o domínio | Nome ocupado ou já tens um `dedyn.io` | Outro nome, ou apaga o anterior |
| deSEC responde 400 num registo | TTL abaixo do mínimo do domínio, TXT sem aspas internas ou CNAME sem ponto final | Lê a mensagem: diz o campo |
| Perímetro: "domínio inválido ou sufixo público" | Escreveste `dedyn.io` sozinho, ou com `https://` | Só `NOME.dedyn.io` |
| Verificar dá "missing" | TXT ainda não visível, ou cache do resolver | `dig` ao `ns1.desec.io`, esperar 5 min |
| Verificar dá "mismatch" | Valor com espaços, aspas a mais ou de outro registo | Copiar outra vez do painel |
| Verificar dá erro 503 | O resolver do Perímetro não chega à Internet | Confirmar a rede da VM; `docker compose ... logs resolver` |
| Scan falha com "verificação TXT já não é válida" | Apagaste o TXT | Voltar a publicá-lo |
| Scan acaba "sem alvos" mas há achados de DNS | Nenhum nome tem IP | Normal sem alvo web |
| Alvo web em PASSIVE | Sem PTR no teu domínio | Esperado (secção 0) |
| GitHub Pages sem certificado | DNS ainda a propagar, ou CAA sem `letsencrypt.org` | Esperar; confirmar o CAA |

## Fontes

- deSEC: [gestão de domínios](https://desec.readthedocs.io/en/latest/dns/domains.html),
  [registos (RRsets)](https://desec.readthedocs.io/en/latest/dns/rrsets.html),
  [conta](https://desec.readthedocs.io/en/latest/auth/account.html),
  [tokens](https://desec.readthedocs.io/en/latest/auth/tokens.html)
- GitHub Pages: [domínio personalizado](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site),
  [verificar o domínio](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages)
- Oracle: [FAQ do Free Tier](https://www.oracle.com/cloud/free/faq/)
- is-a.dev: [README do registo](https://github.com/is-a-dev/register)
- Perímetro: `src/perimetro/core/verification.py`, `core/domain.py`, `core/netpolicy.py`,
  `orchestrator/planner.py`, `dnscheck/checks.py`, `docs/pentest.md`, `docs/operacao.md`
