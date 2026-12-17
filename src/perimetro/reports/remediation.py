"""Como corrigir cada achado: o que fazer e a configuração pronta a colar (ADR 0046).

Para cada regra há um título (a ação, numa frase) e receitas por plataforma: Caddy,
nginx, Apache, DNS (zona em formato BIND) ou "geral" (passos sem configuração). Os nomes
entram por substituição literal de ``{host}`` e ``{dominio}``; as chavetas da sintaxe do
nginx e do Caddy ficam intactas (nunca se usa ``str.format``).

As receitas são conservadoras: começam pelo modo que não parte o site (CSP só a
reportar, HSTS sem preload, DMARC em p=none com relatórios) e dizem qual é o passo
seguinte. Quem aplica decide; o Perímetro não mexe na configuração de ninguém.

Módulo puro: sem rede, sem BD.
"""

from __future__ import annotations

from dataclasses import dataclass

PLATFORMS = ("caddy", "nginx", "apache", "dns", "geral")


@dataclass(frozen=True, slots=True)
class Recipe:
    plataforma: str  # um de PLATFORMS
    texto: str
    comando: bool = False  # linha de comandos (certbot...), não configuração


@dataclass(frozen=True, slots=True)
class Remedy:
    titulo: str  # a ação, no infinitivo
    receitas: tuple[Recipe, ...]
    nota: str = ""  # cuidado a ter ou passo seguinte

    def render(self, host: str, dominio: str) -> Remedy:
        def fill(text: str) -> str:
            return text.replace("{host}", host).replace("{dominio}", dominio)

        return Remedy(
            fill(self.titulo),
            tuple(Recipe(r.plataforma, fill(r.texto), r.comando) for r in self.receitas),
            fill(self.nota),
        )


def _r(plataforma: str, texto: str, *, comando: bool = False) -> Recipe:
    if plataforma not in PLATFORMS:
        raise ValueError(plataforma)
    return Recipe(plataforma, texto.strip("\n"), comando)


_HSTS = Remedy(
    "Ativar HSTS em {host}",
    (
        _r(
            "caddy",
            """
{host} {
\theader Strict-Transport-Security "max-age=31536000; includeSubDomains"
}
""",
        ),
        _r(
            "nginx",
            """
# no bloco server { listen 443 ssl; server_name {host}; ... }
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
""",
        ),
        _r(
            "apache",
            """
# a2enmod headers; no <VirtualHost *:443> de {host}
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
""",
        ),
    ),
    "Se algum subdomínio ainda só funciona em HTTP, comece com max-age=300 e sem "
    "includeSubDomains. Não peça preload antes de tudo estar em HTTPS.",
)

_CSP_VALUE = (
    "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; "
    "form-action 'self'"
)
_CSP = Remedy(
    "Definir uma Content-Security-Policy em {host}, primeiro só a reportar",
    (
        _r(
            "caddy",
            f"""
{{host}} {{
\theader Content-Security-Policy-Report-Only "{_CSP_VALUE}"
}}
""",
        ),
        _r(
            "nginx",
            f"""
add_header Content-Security-Policy-Report-Only "{_CSP_VALUE}" always;
""",
        ),
        _r(
            "apache",
            f"""
Header always set Content-Security-Policy-Report-Only "{_CSP_VALUE}"
""",
        ),
    ),
    "Veja na consola do browser o que a política bloquearia (WordPress e plugins costumam "
    "precisar de exceções) e só depois troque Report-Only por Content-Security-Policy.",
)

_TLS_OLD = Remedy(
    "Desligar TLS 1.0 e 1.1 em {host}",
    (
        _r(
            "caddy",
            """
# O Caddy já só aceita TLS 1.2 ou superior; se esta resposta vem de outro servidor
# (balanceador, appliance), corrija-o lá.
{host} {
\ttls {
\t\tprotocols tls1.2 tls1.3
\t}
}
""",
        ),
        _r("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
        _r("apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
    ),
    "Clientes muito antigos (Windows 7 sem atualizações, Android 4.3) deixam de ligar.",
)

_CERT_RENEW = Remedy(
    "Renovar o certificado de {host} e confirmar a renovação automática",
    (
        _r(
            "caddy",
            "# O Caddy renova sozinho; veja porque falhou:\njournalctl -u caddy | grep -i acme",
            comando=True,
        ),
        _r(
            "nginx",
            """
certbot renew --cert-name {host} && systemctl reload nginx
systemctl list-timers | grep -i certbot   # a renovação automática tem de aparecer
""",
            comando=True,
        ),
        _r(
            "apache",
            """
certbot renew --cert-name {host} && systemctl reload apache2
systemctl list-timers | grep -i certbot
""",
            comando=True,
        ),
    ),
)

_CERT_PUBLIC = Remedy(
    "Trocar o certificado de {host} por um de uma autoridade pública",
    (
        _r("caddy", "# Retire 'tls internal' do bloco {host}: o Caddy pede um certificado ACME."),
        _r("nginx", "certbot --nginx -d {host}", comando=True),
        _r("apache", "certbot --apache -d {host}", comando=True),
    ),
)

_CERT_NAME = Remedy(
    "Incluir {host} no certificado que o servidor apresenta",
    (
        _r("caddy", "# Acrescente {host} aos endereços do bloco do site."),
        _r("nginx", "certbot --nginx --expand -d {dominio} -d {host}", comando=True),
        _r("apache", "certbot --apache --expand -d {dominio} -d {host}", comando=True),
    ),
    "Se {host} já não é usado, apague o registo DNS em vez de emitir certificado.",
)

_HIDDEN = Remedy(
    "Bloquear o acesso a ficheiros ocultos (.git, .env) em {host}",
    (
        _r(
            "caddy",
            """
{host} {
\t@ocultos path /.git /.git/* /.env /.svn/* /.hg/*
\trespond @ocultos 404
}
""",
        ),
        _r(
            "nginx",
            """
location ~ /\\.(?!well-known/) {
    return 404;
}
""",
        ),
        _r(
            "apache",
            """
RedirectMatch 404 "/\\.(?!well-known/)"
""",
        ),
        _r(
            "geral",
            "Retire a pasta .git da raiz pública. Assuma que o histórico foi descarregado: "
            "rode as palavras-passe e chaves que alguma vez lá estiveram.",
        ),
    ),
)

_SOURCE_MAP = Remedy(
    "Deixar de publicar os source maps em {host}",
    (
        _r("caddy", "{host} {\n\t@mapas path *.map\n\trespond @mapas 404\n}"),
        _r("nginx", "location ~* \\.map$ {\n    return 404;\n}"),
        _r("apache", '<FilesMatch "\\.map$">\n    Require all denied\n</FilesMatch>'),
        _r(
            "geral",
            "Na build de produção: Vite build.sourcemap = false; webpack devtool = false; "
            "ou envie os mapas só para a ferramenta de erros (Sentry) e não para o servidor.",
        ),
    ),
)

_SECRET = Remedy(
    "Revogar a chave exposta no JavaScript de {host} e tirá-la do código do browser",
    (
        _r(
            "geral",
            "1. Revogue ou rode a chave no fornecedor (é pública desde que o ficheiro foi "
            "publicado).\n2. Veja nos registos do fornecedor se foi usada por terceiros.\n"
            "3. Mova a chamada para o servidor: o browser nunca deve ter a chave.",
        ),
    ),
)

# Serviços que não deviam estar abertos à Internet (ADR 0049). O comando depende do
# serviço e de onde corre, por isso a receita é a regra de firewall e o bind, em geral.
_EXPOSED = Remedy(
    "Fechar o serviço de {host} à Internet",
    (
        _r(
            "geral",
            "1. Se o serviço não precisa de ser público, ponha-o a escutar só na rede "
            "interna (bind 127.0.0.1 ou o IP privado), não em 0.0.0.0.\n"
            "2. Bloqueie a porta na firewall do servidor ou do fornecedor de cloud "
            "(security group) e permita só os IP de quem administra, de preferência "
            "através de VPN.\n"
            "3. Confirme que o serviço exige autenticação, mesmo na rede interna.\n"
            "4. Veja nos registos do serviço se houve acessos de IP desconhecidos.\n\n"
            "# nftables: só a VPN (10.8.0.0/24 no exemplo) chega à porta <porta>\n"
            "nft add rule inet filter input ip saddr != 10.8.0.0/24 tcp dport <porta> drop\n"
            "# ufw (Ubuntu)\n"
            "ufw deny <porta>/tcp\n"
            "# Docker: publicar só em localhost, por exemplo -p 127.0.0.1:6379:6379",
        ),
    ),
    "O Perímetro só viu a porta aberta; não tentou autenticar-se nem ler dados.",
)

_ORIGIN = Remedy(
    "Aceitar ligações à origem de {host} só a partir da CDN ou WAF",
    (
        _r(
            "nginx",
            """
# /etc/nginx/cdn-permitidos.conf: uma linha "allow <bloco>;" por bloco publicado pela CDN
include /etc/nginx/cdn-permitidos.conf;
deny all;
""",
        ),
        _r(
            "apache",
            """
<Location "/">
    # um "Require ip <bloco>" por bloco publicado pela CDN
    Require ip 192.0.2.0/24
</Location>
""",
        ),
        _r(
            "geral",
            "Melhor ainda: firewall do servidor só com os blocos da CDN nas portas 80/443, "
            "ou um túnel de saída (por exemplo, Cloudflare Tunnel) e nenhuma porta aberta.",
        ),
    ),
    "Atualize a lista quando a CDN publicar blocos novos.",
)

_TAKEOVER = Remedy(
    "Apagar o registo DNS pendente de {host}",
    (
        _r(
            "dns",
            """
; apagar o registo CNAME de {host}: aponta para um serviço que já não é seu
""",
        ),
        _r(
            "geral",
            "Se ainda precisa do nome, volte a criar o recurso no fornecedor antes de mais "
            "alguém o fazer. Depois, inclua a limpeza de DNS no processo de desativar serviços.",
        ),
    ),
)

_SPF_MISSING = Remedy(
    "Publicar um registo SPF em {dominio}",
    (
        _r(
            "dns",
            """
; Microsoft 365:
{dominio}. 3600 IN TXT "v=spf1 include:spf.protection.outlook.com -all"
; Google Workspace:
{dominio}. 3600 IN TXT "v=spf1 include:_spf.google.com -all"
; domínio que não envia email:
{dominio}. 3600 IN TXT "v=spf1 -all"
""",
        ),
    ),
    "Um só registo SPF por nome. Inclua todos os serviços que enviam em seu nome "
    "(faturação, newsletter, CRM) antes de usar -all.",
)

_SPF_FIX = Remedy(
    "Corrigir o registo SPF de {dominio}",
    (
        _r(
            "dns",
            """
; um só registo, a terminar em -all (ou ~all durante a transição), nunca +all ou ?all
{dominio}. 3600 IN TXT "v=spf1 include:spf.protection.outlook.com -all"
""",
        ),
        _r(
            "geral",
            "Mais de 10 consultas DNS: retire os include de serviços que já não usa ou "
            "troque-os pelos IP (ip4:/ip6:) que o fornecedor documenta.",
        ),
    ),
)

_DMARC_MISSING = Remedy(
    "Publicar uma política DMARC em {dominio}, começando por monitorizar",
    (
        _r(
            "dns",
            """
_dmarc.{dominio}. 3600 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@{dominio}; fo=1"
""",
        ),
    ),
    "Leia os relatórios 2 a 4 semanas, corrija SPF/DKIM dos serviços legítimos e passe a "
    "p=quarantine e depois p=reject.",
)

_DMARC_ENFORCE = Remedy(
    "Passar a política DMARC de {dominio} a proteger",
    (
        _r(
            "dns",
            """
_dmarc.{dominio}. 3600 IN TXT "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{dominio}"
; depois de algumas semanas sem falsos positivos:
_dmarc.{dominio}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{dominio}"
""",
        ),
    ),
)

_DMARC_REPORTS = Remedy(
    "Pedir relatórios DMARC para {dominio}",
    (
        _r(
            "dns",
            '_dmarc.{dominio}. 3600 IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@{dominio}"',
        ),
    ),
    "Sem rua= não sabe quem envia em seu nome nem o que a política está a bloquear.",
)

_DKIM = Remedy(
    "Ativar a assinatura DKIM do email de {dominio}",
    (
        _r(
            "dns",
            """
; Microsoft 365 (os valores exatos aparecem no portal Defender > Email authentication):
; <d> = domínio com hífens em vez de pontos, <t> = nome do inquilino
selector1._domainkey.{dominio}. 3600 IN CNAME selector1-<d>._domainkey.<t>.onmicrosoft.com.
selector2._domainkey.{dominio}. 3600 IN CNAME selector2-<d>._domainkey.<t>.onmicrosoft.com.
""",
        ),
        _r(
            "geral",
            "Google Workspace: Consola de administração > Gmail > Autenticar email > Gerar "
            "registo; publique o TXT google._domainkey e carregue em Iniciar autenticação.",
        ),
    ),
)

_MTA_STS = Remedy(
    "Publicar MTA-STS e TLS-RPT em {dominio}",
    (
        _r(
            "dns",
            """
_mta-sts.{dominio}. 3600 IN TXT "v=STSv1; id=20260101T000000"
_smtp._tls.{dominio}. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{dominio}"
""",
        ),
        _r(
            "caddy",
            """
mta-sts.{dominio} {
\trespond /.well-known/mta-sts.txt <<POLITICA
\t\tversion: STSv1
\t\tmode: testing
\t\tmx: *.mail.protection.outlook.com
\t\tmax_age: 86400
\t\tPOLITICA
}
""",
        ),
    ),
    "Troque mx pelos seus MX. Depois de uma semana de relatórios sem falhas, passe a "
    "mode: enforce, aumente max_age e mude o id do registo TXT.",
)

_CAA = Remedy(
    "Indicar em DNS que autoridades podem emitir certificados para {dominio}",
    (
        _r(
            "dns",
            """
{dominio}. 3600 IN CAA 0 issue "letsencrypt.org"
{dominio}. 3600 IN CAA 0 iodef "mailto:seguranca@{dominio}"
""",
        ),
    ),
    "Acrescente uma linha issue por cada autoridade que usa (por exemplo, digicert.com ou "
    "sectigo.com) antes de publicar, senão a renovação dessas falha.",
)

_DNSSEC = Remedy(
    "Ativar DNSSEC em {dominio}",
    (
        _r(
            "geral",
            "1. Ative a assinatura no fornecedor de DNS (Cloudflare, Route 53, PTisp...).\n"
            "2. Copie o registo DS que ele mostra para o registrar (em .pt, pelo registrar "
            "no DNS.PT).\n3. Confirme com: delv @1.1.1.1 {dominio} SOA",
        ),
    ),
)

_LOOKALIKE = Remedy(
    "Acompanhar o domínio parecido com {dominio} e preparar a equipa",
    (
        _r(
            "geral",
            "1. Avise a equipa e os clientes de que podem chegar emails desse domínio.\n"
            "2. Se imita a marca, denuncie ao registrar (contacto de abuso no WHOIS/RDAP).\n"
            "3. Bloqueie o domínio no filtro de email (Microsoft 365: Tenant Allow/Block List).",
        ),
    ),
)

_LEAKS = Remedy(
    "Mudar as palavras-passe das contas de {dominio} que aparecem em fugas",
    (
        _r(
            "geral",
            "1. Peça a mudança de palavra-passe às contas listadas e termine as sessões.\n"
            "2. Confirme que todas têm MFA (de preferência sem SMS).\n"
            "3. Veja nos registos de início de sessão se houve acessos estranhos.",
        ),
    ),
)

_CVE = Remedy(
    "Atualizar o software vulnerável em {host}",
    (
        _r(
            "geral",
            "1. Aplique a versão corrigida indicada no aviso do fornecedor da CVE.\n"
            "2. Se não puder já: retire o serviço da Internet ou limite-o por IP ou VPN.\n"
            "3. Depois, peça o re-teste do achado no painel.",
        ),
    ),
)

_KEV = Remedy(
    "Corrigir já e verificar sinais de intrusão em {host}",
    (
        _r(
            "geral",
            "A falha está a ser explorada (lista KEV da CISA).\n"
            "1. Aplique a correção ou a mitigação do fornecedor hoje.\n"
            "2. Siga as instruções de deteção do aviso do fornecedor ou da CISA: a máquina "
            "pode ter sido comprometida antes da correção.\n"
            "3. Interfaces de gestão nunca expostas à Internet.",
        ),
    ),
)

_EOL = Remedy(
    "Atualizar o software em fim de vida em {host}",
    (
        _r(
            "geral",
            "1. Confirme a versão no servidor (nginx -v, apache2 -v, php -v...). Se é o pacote "
            "da distribuição com correções (backports), veja se a própria distribuição ainda "
            "tem suporte.\n2. Atualize para um ciclo com suporte ou migre o serviço.\n"
            "3. Até lá, esconda a versão (server_tokens off; ServerTokens Prod) e limite o "
            "acesso ao que é público.",
        ),
    ),
)

_DOMAIN_EXPIRY = Remedy(
    "Renovar o registo de {dominio}",
    (
        _r(
            "geral",
            "1. Renove no registrar (em .pt, pelo registrar escolhido no DNS.PT).\n"
            "2. Ative a renovação automática com um cartão válido.\n3. Use como contacto "
            "do registo um endereço que não dependa deste domínio, para os avisos chegarem "
            "mesmo que ele expire.",
        ),
    ),
)

_BY_RULE: dict[str, Remedy] = {
    "http-hsts-em-falta": _HSTS,
    "http-csp-em-falta": _CSP,
    "tls-versao-antiga": _TLS_OLD,
    "tls-certificado-expirado": _CERT_RENEW,
    "tls-certificado-a-expirar": _CERT_RENEW,
    "tls-certificado-autoassinado": _CERT_PUBLIC,
    "tls-nome-nao-coincide": _CERT_NAME,
    "git-config": _HIDDEN,
    "source-map-exposto": _SOURCE_MAP,
    "origem-exposta": _ORIGIN,
    "dns-subdominio-takeover": _TAKEOVER,
    "dns-cname-pendente": _TAKEOVER,
    "dns-cname-dominio-livre": _TAKEOVER,
    "dns-spf-em-falta": _SPF_MISSING,
    "dns-spf-sem-all": _SPF_FIX,
    "dns-spf-permissivo": _SPF_FIX,
    "dns-spf-varios-registos": _SPF_FIX,
    "dns-spf-demasiadas-consultas": _SPF_FIX,
    "dns-dmarc-em-falta": _DMARC_MISSING,
    "dns-dmarc-sem-protecao": _DMARC_ENFORCE,
    "dns-dmarc-parcial": _DMARC_ENFORCE,
    "dns-dmarc-sem-relatorios": _DMARC_REPORTS,
    "dns-dkim-nao-encontrado": _DKIM,
    "dns-mta-sts-em-falta": _MTA_STS,
    "dns-caa-em-falta": _CAA,
    "dns-dnssec-inativo": _DNSSEC,
    "dns-parecido-registado": _LOOKALIKE,
    "dns-parecido-com-email": _LOOKALIKE,
    "fuga-credenciais": _LEAKS,
    "software-fim-de-vida": _EOL,
    "dominio-a-expirar": _DOMAIN_EXPIRY,
    "produto_borda_kev": _KEV,
    "produto_kev": _KEV,
}
_BY_PREFIX: tuple[tuple[str, Remedy], ...] = (
    ("segredo-", _SECRET),
    ("servico-exposto-", _EXPOSED),
)

KNOWN_RULES = frozenset(_BY_RULE)


def remedy_for(
    rule: str | None, cve: str | None, *, kev: bool, host: str, dominio: str
) -> Remedy | None:
    """A correção do achado, já com os nomes; None se não houver receita."""
    found: Remedy | None = None
    if cve:
        found = _KEV if kev else _CVE
    elif rule:
        found = _BY_RULE.get(rule) or next(
            (r for prefix, r in _BY_PREFIX if rule.startswith(prefix)), None
        )
    return None if found is None else found.render(host, dominio)


def all_remedies(host: str, dominio: str) -> tuple[Remedy, ...]:
    """Todas as correções, sem repetidos, já com os nomes (para os testes de validação)."""
    unique: dict[int, Remedy] = {}
    for r in (*_BY_RULE.values(), *(r for _, r in _BY_PREFIX), _CVE, _KEV):
        unique.setdefault(id(r), r)
    return tuple(r.render(host, dominio) for r in unique.values())
