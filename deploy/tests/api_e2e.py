"""Ponta a ponta pela API, com a stack completa e o alvo do laboratório.

Fluxo real de um cliente: organização criada pelo operador -> admin regista o domínio
-> publica o TXT -> verifica -> analista pede o scan -> orquestrador planeia e despacha
-> egress abre -> nmap/httpx/nuclei reais -> processador grava -> achados na API -> exportação CSV e PDF.

Também confirma, na stack real, as regras de acesso: sem MFA 401, viewer não pede
scans (403), outra organização não vê nada (404).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_support import ISSUER, token, write_txt

DEPLOY = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "lab/compose.lab.yaml"]
API = "http://127.0.0.1:8000"


def compose(*args: str) -> str:
    return subprocess.run(
        [*COMPOSE, *args], cwd=DEPLOY, capture_output=True, text=True, check=True, timeout=300
    ).stdout


def create_org(name: str, admin_sub: str) -> str:
    out = compose(
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--entrypoint",
        "python",
        "processor",
        "-I",
        "-m",
        "perimetro.db.cli",
        "create-org",
        name,
        ISSUER,
        admin_sub,
    )
    return out.strip().splitlines()[-1]


def container_ip(service: str, network_suffix: str) -> str:
    cid = compose("ps", "-q", service).strip()
    out = subprocess.run(
        ["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for name, net in json.loads(out).items():
        if name.endswith(network_suffix):
            return str(net["IPAddress"])
    raise SystemExit(f"sem IP de {service} em {network_suffix}")


REACH = """
import socket, sys
for host, port in [tuple(x.split(":")) for x in sys.argv[1:]]:
    try:
        socket.create_connection((host, int(port)), timeout=4).close(); print("aberto", host, port)
    except OSError as e:
        print("fechado", host, port, type(e).__name__)
"""


def worker_reaches(*targets: str) -> list[str]:
    out = compose(
        # exec no worker em execução: só o IP fixo dele está em workers_v4.
        "exec",
        "-T",
        "worker-vuln",
        "python",
        "-I",
        "-c",
        REACH,
        *targets,
    )
    lines = out.splitlines()
    if sum(line.startswith("fechado") for line in lines) + sum(
        line.startswith("aberto") for line in lines
    ) != len(targets):
        raise SystemExit(f"FALHA: sonda incompleta: {out!r}")
    return [line for line in lines if line.startswith("aberto")]


def auth(sub: str, **kw: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(sub, **kw)}"}


def wait_api() -> None:
    for _ in range(90):
        try:
            if httpx.get(f"{API}/healthz", timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise SystemExit("FALHA: a API não arrancou")


def wait_scan(c: httpx.Client, org: str, scan: dict[str, Any]) -> dict[str, Any]:
    deadline = time.monotonic() + 20 * 60
    state: dict[str, Any] = scan
    while time.monotonic() < deadline:
        state = c.get(f"/v1/orgs/{org}/scans/{scan['id']}", headers=auth("admin-a")).json()
        if state["status"] in ("done", "failed"):
            break
        time.sleep(10)
    return state


def set_git_exposed(exposed: bool) -> None:
    """Recria o alvo do laboratório com ou sem o /.git/ exposto."""
    subprocess.run(
        [*COMPOSE, "up", "-d", "--no-deps", "--force-recreate", "lab-target"],
        cwd=DEPLOY,
        env={**os.environ, "LAB_GIT_EXPOSTO": "1" if exposed else "0"},
        capture_output=True,
        check=True,
        timeout=120,
    )
    time.sleep(3)


def changes_test(c: httpx.Client, org: str, domain_id: str, first_scan: str, check: Any) -> None:
    """Diferenças entre scans: o cliente corrige o /.git/ e o scan seguinte mostra-o."""
    changes = c.get(f"/v1/orgs/{org}/scans/{first_scan}/changes", headers=auth("admin-a")).json()
    check(
        any(x["kind"] == "novo" and x["rule"] == "git-config" for x in changes["changes"]),
        f"1.º scan: git-config aparece como novo ({changes['novos']} novos)",
    )
    set_git_exposed(False)
    try:
        # O 2.º scan é o re-teste do próprio achado (ADR 0038): mesmo nome, mesmas regras.
        before = c.get(f"/v1/orgs/{org}/findings", headers=auth("admin-a")).json()
        git = next(f for f in before if f["rule"] == "git-config")
        r = c.post(f"/v1/orgs/{org}/findings/{git['id']}/retest", headers=auth("admin-a"))
        check(r.status_code == 202, f"re-teste do git-config pedido ({r.status_code})")
        check(
            r.json()["hostnames"] == ["alvo.example.com"] and r.json()["retest_of"] == git["id"],
            f"re-teste limitado ao nome do achado ({r.json()['hostnames']})",
        )
        state = wait_scan(c, org, r.json())
        check(state["status"] == "done", f"2.º scan terminou com sucesso ({state['status']})")
        second = c.get(
            f"/v1/orgs/{org}/scans/{state['id']}/changes", headers=auth("admin-a")
        ).json()
        print("alterações do 2.º scan:", second)
        check(
            [(x["kind"], x["rule"]) for x in second["changes"] if x["rule"] == "git-config"]
            == [("corrigido", "git-config")]
            and second["corrigidos"] == 1,
            "2.º scan: só o git-config, corrigido pelo cliente, aparece como corrigido",
        )
        findings = c.get(f"/v1/orgs/{org}/findings", headers=auth("admin-a")).json()
        check(
            all(f["status"] == "corrigido" for f in findings if f["rule"] == "git-config"),
            "achado git-config com estado corrigido",
        )
        detail = c.get(f"/v1/orgs/{org}/findings/{git['id']}", headers=auth("admin-a")).json()
        check(
            detail["reteste"]
            == {"scan_id": state["id"], "estado": "done", "resultado": "corrigido"},
            f"re-teste: resultado corrigido no próprio achado ({detail['reteste']})",
        )
    finally:
        set_git_exposed(True)


def schedule_test(c: httpx.Client, org: str, domain_id: str, check: Any) -> None:
    """Agendamento: o orquestrador cria o scan sozinho (1.ª execução ~1 min depois)."""
    url = f"/v1/orgs/{org}/domains/{domain_id}/schedule"
    body = {"frequency": "diario", "hostnames": ["alvo.example.com"]}
    r = c.put(url, json=body, headers=auth("admin-a"))
    check(r.status_code == 200, f"agendamento diário gravado ({r.status_code})")
    before = {s["id"] for s in c.get(f"/v1/orgs/{org}/scans", headers=auth("admin-a")).json()}
    deadline = time.monotonic() + 4 * 60
    new: list[dict[str, Any]] = []
    while time.monotonic() < deadline and not new:
        time.sleep(10)
        scans = c.get(f"/v1/orgs/{org}/scans", headers=auth("admin-a")).json()
        new = [s for s in scans if s["id"] not in before]
    check(len(new) == 1, f"o orquestrador criou 1 scan a partir do agendamento ({len(new)})")
    sched = c.get(url, headers=auth("admin-a")).json()
    check(
        sched["last_result"].startswith("scan ") and sched["next_run"] > sched["last_run"],
        f"agendamento avançou para o dia seguinte ({sched['last_result']})",
    )
    if new:
        state = wait_scan(c, org, new[0])
        check(state["status"] == "done", f"scan agendado terminou ({state['status']})")
    c.delete(url, headers=auth("admin-a"))


def webhook_records() -> list[dict[str, Any]]:
    out = compose("logs", "--no-color", "--no-log-prefix", "lab-webhook")
    return [json.loads(line[8:]) for line in out.splitlines() if line.startswith("WEBHOOK ")]


def create_webhook(c: httpx.Client, org: str, check: Any) -> dict[str, Any]:
    url = f"/v1/orgs/{org}/alerts"
    bad = {"kind": "webhook", "target": "https://169.254.169.254/latest/meta-data/"}
    check(
        c.post(url, json=bad, headers=auth("admin-a")).status_code == 422,
        "webhook para IP interno recusado",
    )
    hook = {
        "kind": "webhook",
        "target": "https://recetor.lab.invalid/perimetro?canal=1",
        "min_tier": "P4",
    }
    r = c.post(url, json=hook, headers=auth("viewer-a"))
    check(r.status_code in (403, 404), f"viewer não cria alertas ({r.status_code})")
    r = c.post(url, json=hook, headers=auth("admin-a"))
    check(
        r.status_code == 201 and bool(r.json().get("segredo")),
        f"canal de webhook criado ({r.status_code})",
    )
    return dict(r.json())


def alert_test(
    c: httpx.Client, org: str, channel: dict[str, Any], scan_id: str, check: Any
) -> None:
    """O processador põe o alerta na caixa de saída; o serviço de alertas assina e envia
    ao recetor do laboratório pelo IP validado, com TLS verificado pela CA de teste."""
    got: list[dict[str, Any]] = []
    for _ in range(60):
        got = [r for r in webhook_records() if scan_id in base64.b64decode(r["corpo_b64"]).decode()]
        if got:
            break
        time.sleep(2)
    check(len(got) == 1, f"um alerta recebido pelo recetor ({len(got)})")
    if not got:
        print(compose("logs", "--no-color", "notifier", "lab-webhook")[-3000:])
        return
    rec = got[0]
    body = base64.b64decode(rec["corpo_b64"])
    parts = dict(p.split("=", 1) for p in (rec["assinatura"] or "").split(","))
    secret = channel["segredo"].encode()
    expected = hmac.new(
        secret, parts.get("t", "").encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    check(hmac.compare_digest(parts.get("v1", ""), expected), "assinatura HMAC do alerta confere")
    check(abs(time.time() - int(parts.get("t", "0"))) < 600, "carimbo temporal recente")
    payload = json.loads(body)
    check(
        rec["host"] == "recetor.lab.invalid"
        and rec["caminho"] == "/perimetro?canal=1"
        and rec["tipo"] == "application/json"
        and payload["tipo"] == "perimetro.scan.alteracoes"
        and payload["dominio"] == "example.com"
        and payload["novos"] >= 1
        and any(a["regra"] == "git-config" for a in payload["achados"]),
        f"conteúdo do alerta ({payload.get('novos')} novos)",
    )
    listed = c.get(f"/v1/orgs/{org}/alerts", headers=auth("admin-a")).json()
    check(
        [x["last_status"] for x in listed if x["id"] == channel["id"]] == ["enviado"],
        "estado do canal: enviado",
    )
    check(all("segredo" not in x for x in listed), "o segredo não volta a ser mostrado")
    check(
        c.get(f"/v1/orgs/{org}/alerts", headers=auth("admin-b")).status_code == 404,
        "alertas invisíveis para outra organização",
    )


def main() -> int:
    ok = True

    def check(cond: bool, what: str) -> None:
        nonlocal ok
        print(("ok    " if cond else "FALHA ") + what)
        ok = ok and cond

    wait_api()
    # Um worker comprometido não chega à zona core: BD, API, orquestrador, resolver core.
    core = [
        f"{container_ip('postgres', '_core')}:5432",
        f"{container_ip('api', '_edge')}:8000",
        f"{container_ip('api', '_core')}:8000",
        f"{container_ip('processor', '_core')}:5432",
        "172.31.251.53:53",
    ]
    opened = worker_reaches(*core)
    check(opened == [], f"worker não chega à zona core {core}: {opened}")

    org = create_org("Lab A", "admin-a")
    other = create_org("Lab B", "admin-b")
    c = httpx.Client(base_url=API, timeout=30)

    check(
        c.get(f"/v1/orgs/{org}/domains", headers=auth("admin-a", mfa=False)).status_code == 401,
        "token sem MFA recusado (401)",
    )
    check(
        c.get(f"/v1/orgs/{org}/domains", headers=auth("admin-b")).status_code == 404,
        "admin de outra organização recebe 404",
    )

    r = c.post(f"/v1/orgs/{org}/domains", json={"name": "example.com"}, headers=auth("admin-a"))
    check(r.status_code == 201, f"domínio registado ({r.status_code})")
    domain = r.json()
    r = c.post(
        f"/v1/orgs/{org}/scans",
        json={"domain_id": domain["id"], "hostnames": ["alvo.example.com"]},
        headers=auth("admin-a"),
    )
    check(r.status_code == 409, "scan recusado antes da verificação TXT")

    # O cliente publica o TXT (o resolver do lab é reiniciado para o carregar).
    write_txt(domain["txt_record_value"])
    compose("restart", "resolver")
    time.sleep(2)
    r = c.post(f"/v1/orgs/{org}/domains/{domain['id']}/verify", headers=auth("admin-a"))
    check(r.json().get("status") == "verified", f"domínio verificado: {r.json()}")

    channel = create_webhook(c, org, check)
    r = c.post(
        f"/v1/orgs/{org}/scans",
        json={"domain_id": domain["id"], "hostnames": ["alvo.example.com"]},
        headers=auth("admin-a"),
    )
    check(r.status_code == 202, f"scan pedido ({r.status_code})")
    scan = r.json()
    check(
        c.get(f"/v1/orgs/{other}/scans/{scan['id']}", headers=auth("admin-b")).status_code == 404,
        "scan invisível para outra organização",
    )

    state = wait_scan(c, org, scan)
    print("scan:", state)
    check(state["status"] == "done", "scan terminou com sucesso")
    check(
        sorted(s["tool"] for s in state.get("steps", [])) == ["httpx", "jsscan", "nmap", "nuclei"]
        and all(s["status"] == "ok" for s in state.get("steps", [])),
        "4 passos ok",
    )

    findings = c.get(f"/v1/orgs/{org}/findings", headers=auth("admin-a")).json()
    print("achados:", [(f["rule"], f["tier"], f["confidence"]) for f in findings])
    check(
        any(f["rule"] == "git-config" and f["tier"] == "P1" for f in findings),
        "/.git/config exposto encontrado como P1",
    )
    # Prova aberta a pedido (ADR 0053): API sem KEK, processador real, valores mascarados.
    git = next((f for f in findings if f["rule"] == "git-config"), None)
    if git is not None:
        url = f"/v1/orgs/{org}/findings/{git['id']}/evidence"
        proof = c.post(url, headers=auth("admin-a"))
        fields = {x["nome"]: x["valores"] for x in proof.json().get("campos", [])}
        check(
            proof.status_code == 200
            and any("/.git/config" in v for v in fields.get("Endereço testado", [])),
            f"prova do git-config aberta pelo processador ({proof.status_code} {sorted(fields)})",
        )
        foreign = c.post(url, headers=auth("admin-b")).status_code
        check(foreign == 404, f"prova recusada a outra organização ({foreign})")
    web = {f["rule"]: f["tier"] for f in findings}
    expected_web = {
        "tls-certificado-autoassinado": "P3",
        # O certificado do lab vale 2 dias: última semana, P2 (ADR 0047).
        "tls-certificado-a-expirar": "P2",
        # O alvo anuncia nginx/1.18.0, em fim de vida desde 2021 (ADR 0047).
        "software-fim-de-vida": "P2",
        "http-hsts-em-falta": "P4",
        "http-csp-em-falta": "P4",
    }
    check(
        all(web.get(rule) == tier for rule, tier in expected_web.items())
        and "tls-nome-nao-coincide" not in web,
        f"verificações de TLS e cabeçalhos pelo httpx real ({sorted(web)})",
    )
    check(
        web.get("segredo-stripe") == "P1" and web.get("source-map-exposto") == "P3",
        "chave no JavaScript (P1) e source map com código (P3) pelo jsscan real",
    )
    controls = c.get(f"/v1/orgs/{org}/compliance", headers=auth("admin-a")).json()
    by_control = {x["controlo"]: x for x in controls}
    check(
        by_control.get("A.8.4", {}).get("pior_prioridade") == "P1"
        and by_control.get("A.5.14", {}).get("achados_abertos", 0) >= 2
        and "21.º(2)(e)" in by_control,
        f"mapeamento ISO 27001 e NIS2 ({len(controls)} controlos)",
    )
    expected_dns = {
        "dns-spf-permissivo": "P2",
        "dns-dmarc-sem-protecao": "P3",
        "dns-dkim-nao-encontrado": "P4",
        "dns-caa-em-falta": "P4",
    }
    check(
        all(web.get(rule) == tier for rule, tier in expected_dns.items())
        and "dns-subdominio-takeover" not in web
        and "dns-spf-em-falta" not in web,
        f"DNS e email do domínio ({sorted(r for r in web if r.startswith('dns-'))})",
    )
    lookalikes = [
        f
        for f in c.get(f"/v1/orgs/{org}/findings?limit=500", headers=auth("admin-a")).json()
        if f["rule"] == "dns-parecido-com-email"
    ]
    check(
        any(f["hostname"] == "exarnple.com" and f["tier"] == "P2" for f in lookalikes),
        f"domínio parecido com email encontrado só por DNS ({[f['hostname'] for f in lookalikes]})",
    )
    check(
        c.get(f"/v1/orgs/{other}/findings", headers=auth("admin-b")).json() == [],
        "outra organização não vê achados",
    )

    exported = c.get(f"/v1/orgs/{org}/findings.csv", headers=auth("admin-a"))
    body = exported.content.decode("utf-8", "replace")
    check(
        exported.status_code == 200
        and exported.headers.get("content-type", "").startswith("text/csv")
        and '"git-config"' in body
        and '"alvo.example.com"' in body,
        "exportação CSV com o achado",
    )
    report = c.get(f"/v1/orgs/{org}/report.pdf", headers=auth("admin-a"))
    check(
        report.status_code == 200
        and report.content.startswith(b"%PDF-1.7")
        and report.content.rstrip().endswith(b"%%EOF"),
        "relatório PDF gerado",
    )
    surface = c.get(f"/v1/orgs/{org}/report-superficie.pdf", headers=auth("admin-a"))
    check(
        surface.status_code == 200
        and surface.content.startswith(b"%PDF-1.7")
        and surface.content.rstrip().endswith(b"%%EOF"),
        "relatório da superfície de ataque gerado",
    )
    executive = c.get(f"/v1/orgs/{org}/report-executivo.pdf", headers=auth("admin-a"))
    # Conteúdo das páginas; os streams das fontes embutidas têm /Length1 e ficam de fora.
    first_page = b""
    if executive.status_code == 200:
        for match in re.finditer(
            rb"/Length (\d+) /Filter /FlateDecode >>\nstream\n", executive.content
        ):
            data = executive.content[match.end() : match.end() + int(match.group(1))]
            first_page += zlib.decompress(data)
    check(
        executive.content.startswith(b"%PDF-1.7")
        and b"Bloquear o acesso a /.git" in first_page
        and b"alvo.example.com:" in first_page,
        "relatório executivo com a ação para o /.git exposto",
    )
    other_csv = c.get(f"/v1/orgs/{other}/findings.csv", headers=auth("admin-b")).content
    check(b"alvo.example.com" not in other_csv, "CSV de outra organização sem achados alheios")
    alert_test(c, org, channel, scan["id"], check)
    changes_test(c, org, domain["id"], scan["id"], check)
    schedule_test(c, org, domain["id"], check)
    print("RESULTADO:", "OK" if ok else "FALHA")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
