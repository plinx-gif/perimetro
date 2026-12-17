"""Verificações de DNS e email de um domínio verificado (ADR 0034).

Só consultas DNS: nada é enviado aos servidores do cliente nem a serviços de terceiros.
Cada verificação devolve os problemas encontrados e se foi conclusiva. Uma verificação
inconclusiva (timeout, SERVFAIL) não cria achados nem fecha os que existem.

Referências: RFC 7208 (SPF, incluindo o limite de 10 consultas), RFC 7489 (DMARC),
RFC 6376 (DKIM), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), RFC 4033 (DNSSEC),
RFC 8659 (CAA). Subdomain takeover: impressões digitais públicas do projeto
can-i-take-over-xyz, só as que se confirmam por NXDOMAIN.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from perimetro.core.domain import _psl, normalize_hostname
from perimetro.core.errors import InvalidDomainError
from perimetro.dnscheck import lookalike
from perimetro.dnscheck.lookup import Answer, Lookup, Status

SPF_MAX_LOOKUPS = 10  # RFC 7208, 4.6.4
SPF_MAX_QUERIES = 25  # teto do próprio Perímetro ao seguir includes
MAX_HOSTNAMES = 256
# Seletores DKIM habituais: Microsoft 365, Google Workspace e serviços de envio comuns.
DKIM_SELECTORS = (
    "selector1",
    "selector2",
    "google",
    "default",
    "dkim",
    "mail",
    "k1",
    "s1",
    "s2",
)
# Serviços em que um CNAME para um nome que já não existe (NXDOMAIN) basta para outra
# pessoa registar esse nome e servir conteúdo no subdomínio do cliente.
TAKEOVER_SUFFIXES = (
    ".cloudapp.net",
    ".cloudapp.azure.com",
    ".azurewebsites.net",
    ".blob.core.windows.net",
    ".azure-api.net",
    ".azureedge.net",
    ".azurecontainer.io",
    ".azurehdinsight.net",
    ".azurestaticapps.net",
    ".database.windows.net",
    ".trafficmanager.net",
    ".servicebus.windows.net",
    ".redis.cache.windows.net",
    ".search.windows.net",
    ".azurecr.io",
    ".visualstudio.com",
    ".elasticbeanstalk.com",
)

_SPF_RE = re.compile(r"^v=spf1(\s|$)", re.IGNORECASE)
_DMARC_RE = re.compile(r"^v=DMARC1\s*(;|$)", re.IGNORECASE)
_LOOKUP_PREFIXES = ("a:", "a/", "mx:", "mx/", "ptr:", "exists:")


@dataclass(frozen=True, slots=True)
class DnsIssue:
    rule: str
    tier: str
    title: str
    detail: str
    fix: str
    hostname: str | None = None  # nome concreto, quando não é o próprio domínio


@dataclass(slots=True)
class Report:
    issues: list[DnsIssue] = field(default_factory=list)
    conclusive: set[str] = field(default_factory=set)  # famílias de regras verificadas


def _txt(lookup: Lookup, name: str) -> Answer:
    return lookup.query(name, "TXT")


# ------------------------------------------------------------------- SPF


def _spf_records(answer: Answer) -> list[str]:
    return [r for r in answer.records if _SPF_RE.match(r.strip())]


def _count_lookups(lookup: Lookup, record: str, budget: list[int], depth: int = 0) -> int | None:
    """Conta as consultas DNS que o SPF obriga a fazer (RFC 7208). None = inconclusivo."""
    count = 0
    for term in record.split()[1:]:
        t = term.lower().lstrip("+-~?")
        if t.startswith(("include:", "redirect=")):
            count += 1
            target = t.split(":", 1)[1] if t.startswith("include:") else t.split("=", 1)[1]
            if depth >= 5 or budget[0] <= 0 or "%" in target:
                continue  # macros e cadeias profundas: conta só a consulta em si
            budget[0] -= 1
            answer = _txt(lookup, target)
            if not answer.conclusive:
                return None
            nested = _spf_records(answer)
            if len(nested) == 1:
                inner = _count_lookups(lookup, nested[0], budget, depth + 1)
                if inner is None:
                    return None
                count += inner
        elif t in ("a", "mx", "ptr") or t.startswith(_LOOKUP_PREFIXES):
            count += 1
    return count


def check_spf(domain: str, lookup: Lookup, report: Report) -> None:
    answer = _txt(lookup, domain)
    if not answer.conclusive:
        return
    report.conclusive.add("spf")
    records = _spf_records(answer)
    if not records:
        report.issues.append(
            DnsIssue(
                "dns-spf-em-falta",
                "P3",
                "SPF em falta",
                f"{domain} não publica SPF: qualquer servidor pode enviar email em nome do "
                "domínio sem que os destinatários o consigam recusar.",
                'Publicar um TXT "v=spf1 include:spf.protection.outlook.com -all" '
                '(Microsoft 365) ou "v=spf1 -all" se o domínio não envia email.',
            )
        )
        return
    if len(records) > 1:
        report.issues.append(
            DnsIssue(
                "dns-spf-varios-registos",
                "P2",
                "Vários registos SPF",
                f"{domain} tem {len(records)} registos SPF. A RFC 7208 trata isto como erro "
                "permanente: o SPF deixa de proteger o domínio.",
                "Juntar tudo num único TXT v=spf1.",
            )
        )
        return
    record = records[0].strip()
    terms = [t.lower() for t in record.split()[1:]]
    all_terms = [t for t in terms if t.lstrip("+-~?") == "all"]
    if any(t in ("+all", "all", "?all") for t in all_terms):
        report.issues.append(
            DnsIssue(
                "dns-spf-permissivo",
                "P2",
                "SPF aceita qualquer servidor",
                f"O SPF de {domain} termina em {all_terms[-1]}: autoriza ou não "
                "recusa qualquer servidor a enviar email pelo domínio.",
                "Terminar o SPF em -all (ou ~all com DMARC em quarantine ou reject).",
            )
        )
    elif not all_terms and not any(t.startswith("redirect=") for t in terms):
        report.issues.append(
            DnsIssue(
                "dns-spf-sem-all",
                "P3",
                "SPF sem regra final",
                f"O SPF de {domain} não tem 'all' no fim: servidores não listados ficam "
                "com resultado neutro.",
                "Acrescentar -all no fim do registo SPF.",
            )
        )
    lookups = _count_lookups(lookup, record, [SPF_MAX_QUERIES])
    if lookups is not None and lookups > SPF_MAX_LOOKUPS:
        report.issues.append(
            DnsIssue(
                "dns-spf-demasiadas-consultas",
                "P3",
                "SPF com demasiadas consultas DNS",
                f"O SPF de {domain} obriga a {lookups} consultas DNS (máximo 10, RFC 7208). "
                "Os destinatários dão erro permanente e o SPF deixa de valer.",
                "Remover includes que já não são usados ou achatar o registo.",
            )
        )


# ------------------------------------------------------------------- DMARC


def _dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def check_dmarc(domain: str, lookup: Lookup, report: Report) -> None:
    answer = _txt(lookup, f"_dmarc.{domain}")
    if not answer.conclusive:
        return
    report.conclusive.add("dmarc")
    records = [r for r in answer.records if _DMARC_RE.match(r.strip())]
    if len(records) != 1:
        report.issues.append(
            DnsIssue(
                "dns-dmarc-em-falta",
                "P2",
                "DMARC em falta" if not records else "Vários registos DMARC",
                f"_dmarc.{domain} não tem um registo DMARC válido: emails falsos com o "
                "domínio da empresa chegam às caixas dos clientes e fornecedores.",
                'Publicar "v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain + '" e subir '
                "para p=reject depois de rever os relatórios.",
            )
        )
        return
    tags = _dmarc_tags(records[0])
    policy = tags.get("p", "").lower()
    if policy not in ("quarantine", "reject"):
        report.issues.append(
            DnsIssue(
                "dns-dmarc-sem-protecao",
                "P3",
                "DMARC só em monitorização",
                f"O DMARC de {domain} tem p={policy or '(vazio)'}: os emails falsos são "
                "relatados mas continuam a ser entregues.",
                "Passar para p=quarantine e depois p=reject.",
            )
        )
    elif tags.get("pct", "100").strip() != "100":
        report.issues.append(
            DnsIssue(
                "dns-dmarc-parcial",
                "P4",
                "DMARC aplicado só a parte dos emails",
                f"O DMARC de {domain} tem pct={tags['pct']}: o resto dos emails falsos "
                "passa sem a política.",
                "Retirar pct ou pô-lo a 100.",
            )
        )
    if "rua" not in tags:
        report.issues.append(
            DnsIssue(
                "dns-dmarc-sem-relatorios",
                "P4",
                "DMARC sem relatórios",
                f"O DMARC de {domain} não pede relatórios (rua): ninguém vê quem envia "
                "email em nome do domínio.",
                "Acrescentar rua=mailto:<endereço> ao registo DMARC.",
            )
        )


# ------------------------------------------------------------------- email (MX)


def check_mail(domain: str, lookup: Lookup, report: Report) -> None:
    """DKIM e MTA-STS só fazem sentido se o domínio recebe ou envia email (tem MX)."""
    mx = lookup.query(domain, "MX")
    if not mx.conclusive:
        return
    report.conclusive.add("mx")
    if mx.empty or all(r in ("", ".") for r in mx.records):
        report.conclusive.update({"dkim", "mta-sts"})  # sem email: nada a pedir
        return
    answers = [_txt(lookup, f"{s}._domainkey.{domain}") for s in DKIM_SELECTORS]
    if any(a.status is Status.OK and any("p=" in r for r in a.records) for a in answers):
        report.conclusive.add("dkim")
    elif all(a.conclusive for a in answers):
        report.conclusive.add("dkim")
        report.issues.append(
            DnsIssue(
                "dns-dkim-nao-encontrado",
                "P4",
                "DKIM não encontrado nos seletores comuns",
                f"Nenhum dos seletores habituais ({', '.join(DKIM_SELECTORS[:4])}, ...) "
                f"tem chave DKIM em {domain}. Pode existir com outro nome: confirmar no "
                "fornecedor de email.",
                "Ativar o DKIM no fornecedor (no Microsoft 365: Defender, Políticas, DKIM) "
                "e publicar os CNAME indicados.",
            )
        )
    sts = _txt(lookup, f"_mta-sts.{domain}")
    rpt = _txt(lookup, f"_smtp._tls.{domain}")
    if sts.conclusive and rpt.conclusive:
        report.conclusive.add("mta-sts")
        has_sts = any(r.lower().startswith("v=stsv1") for r in sts.records)
        if not has_sts:
            report.issues.append(
                DnsIssue(
                    "dns-mta-sts-em-falta",
                    "P4",
                    "MTA-STS em falta",
                    f"{domain} recebe email mas não publica MTA-STS: quem estiver no "
                    "caminho pode forçar a entrega sem TLS e ler os emails.",
                    "Publicar _mta-sts (TXT v=STSv1) e a política em "
                    f"https://mta-sts.{domain}/.well-known/mta-sts.txt, mais TLS-RPT.",
                )
            )


# ------------------------------------------------------------------- DNSSEC e CAA


def check_dnssec(domain: str, lookup: Lookup, report: Report) -> None:
    ds = lookup.query(domain, "DS")
    if not ds.conclusive:
        return
    report.conclusive.add("dnssec")
    if ds.empty:
        report.issues.append(
            DnsIssue(
                "dns-dnssec-inativo",
                "P4",
                "DNSSEC não ativo",
                f"{domain} não está assinado com DNSSEC: respostas DNS falsificadas "
                "(envenenamento de cache) não são detetadas por quem valida.",
                "Ativar o DNSSEC no fornecedor de DNS e publicar o DS no registo .pt "
                "(ou no registo do TLD).",
            )
        )


def check_caa(domain: str, lookup: Lookup, report: Report) -> None:
    caa = lookup.query(domain, "CAA")
    if not caa.conclusive:
        return
    report.conclusive.add("caa")
    if caa.empty:
        report.issues.append(
            DnsIssue(
                "dns-caa-em-falta",
                "P4",
                "CAA em falta",
                f"{domain} não tem registo CAA: qualquer autoridade de certificação pode "
                "emitir certificados para o domínio.",
                'Publicar CAA com as autoridades usadas, por exemplo 0 issue "letsencrypt.org".',
            )
        )


# ------------------------------------------------------------------- takeover


def _cname_chain(lookup: Lookup, name: str) -> tuple[list[str], Answer | None]:
    chain: list[str] = []
    current = name
    for _ in range(8):
        answer = lookup.query(current, "CNAME")
        if not answer.conclusive:
            return chain, None
        if answer.status is not Status.OK or not answer.records:
            break
        current = answer.records[0]
        chain.append(current)
    if not chain:
        return chain, Answer(Status.NODATA)
    return chain, lookup.query(chain[-1], "A")


def _registrable(name: str) -> str | None:
    """Domínio registável (PSL). Num serviço que está na PSL (github.io, herokuapp.com)
    é o nome da conta nesse serviço: também se "regista"."""
    try:
        found = _psl().privatesuffix(normalize_hostname(name))
    except (InvalidDomainError, ValueError):
        return None
    return str(found) if found else None


def check_takeover(hostnames: Iterable[str], lookup: Lookup, report: Report) -> None:
    conclusive = True
    for host in list(dict.fromkeys(hostnames))[:MAX_HOSTNAMES]:
        chain, final = _cname_chain(lookup, host)
        if final is None:
            conclusive = False
            continue
        if not chain or final.status is not Status.NXDOMAIN:
            continue
        target = chain[-1]
        if any(target.endswith(s) for s in TAKEOVER_SUFFIXES):
            report.issues.append(
                DnsIssue(
                    "dns-subdominio-takeover",
                    "P1",
                    "Subdomínio pode ser tomado por terceiros",
                    f"{host} aponta (CNAME) para {target}, que já não existe. Neste serviço "
                    "qualquer pessoa pode criar um recurso com esse nome e passar a servir "
                    f"páginas em {host}: phishing, roubo de cookies do domínio.",
                    f"Apagar o CNAME de {host} ou recriar o recurso {target} na conta da empresa.",
                    hostname=host,
                )
            )
            continue
        parent = _registrable(target)
        parent_ns = lookup.query(parent, "NS") if parent else None
        if parent_ns is not None and parent_ns.status is Status.NXDOMAIN:
            report.issues.append(
                DnsIssue(
                    "dns-cname-dominio-livre",
                    "P1",
                    "CNAME aponta para um nome livre",
                    f"{host} aponta para {target}, mas {parent} não existe (domínio por "
                    "registar ou conta livre no serviço). Quem o registar controla o "
                    "conteúdo do subdomínio.",
                    f"Apagar o CNAME de {host}.",
                    hostname=host,
                )
            )
        elif parent_ns is None or parent_ns.conclusive:
            report.issues.append(
                DnsIssue(
                    "dns-cname-pendente",
                    "P3",
                    "CNAME pendente",
                    f"{host} aponta para {target}, que não existe. Hoje não serve nada; "
                    "se o nome voltar a ser criado por outra pessoa, passa a servir o "
                    "conteúdo dela.",
                    f"Apagar o CNAME de {host} se já não for usado.",
                    hostname=host,
                )
            )
        else:
            conclusive = False
    if conclusive:
        report.conclusive.add("takeover")


# ------------------------------------------------------------- domínios parecidos


def check_lookalikes(domain: str, lookup: Lookup, report: Report) -> None:
    """Domínios parecidos registados por terceiros (ADR 0040). Só DNS, nunca uma ligação."""
    found, conclusive = lookalike.registered(lookup, lookalike.candidates(domain))
    for name, has_mx in sorted(found.items()):
        if has_mx:
            report.issues.append(
                DnsIssue(
                    "dns-parecido-com-email",
                    "P2",
                    "Domínio parecido registado, com email",
                    f"{name} existe, parece-se com {domain} e aceita email (MX). É o "
                    "cenário típico de phishing e de fraude por email em nome da empresa "
                    "(faturas falsas, pedidos de transferência).",
                    f"Confirmar se {name} é da empresa. Se não for: avisar a equipa e os "
                    "clientes, bloquear o domínio no filtro de email (Microsoft 365: "
                    "Defender, Tenant Allow/Block List) e pedir a suspensão ao registo "
                    "(.pt: DNS.PT; outros: o registar indicado no WHOIS).",
                    hostname=name,
                )
            )
        else:
            report.issues.append(
                DnsIssue(
                    "dns-parecido-registado",
                    "P3",
                    "Domínio parecido registado",
                    f"{name} existe e parece-se com {domain}. Pode ser legítimo, estar "
                    "parado ou ser preparação de phishing.",
                    f"Confirmar se {name} é da empresa; se não for, vigiar e bloquear no "
                    "filtro de email e na web.",
                    hostname=name,
                )
            )
    if conclusive:
        report.conclusive.add("parecido")


FAMILY = {
    "dns-spf-": "spf",
    "dns-dmarc-": "dmarc",
    "dns-dkim-": "dkim",
    "dns-mta-sts-": "mta-sts",
    "dns-dnssec-": "dnssec",
    "dns-caa-": "caa",
    "dns-subdominio-": "takeover",
    "dns-cname-": "takeover",
    "dns-parecido-": "parecido",
}


def family(rule: str) -> str | None:
    for prefix, name in FAMILY.items():
        if rule.startswith(prefix):
            return name
    return None


def run_all(domain: str, hostnames: Iterable[str], lookup: Lookup) -> Report:
    report = Report()
    check_spf(domain, lookup, report)
    check_dmarc(domain, lookup, report)
    check_mail(domain, lookup, report)
    check_dnssec(domain, lookup, report)
    check_caa(domain, lookup, report)
    check_takeover(hostnames, lookup, report)
    check_lookalikes(domain, lookup, report)
    return report
