"""Scan real a um domínio deSEC teu, a partir do laboratório de pentest (docs/dominio-real.md).

Normalmente corre através de ``sudo bash deploy/lab/tudo.sh NOME.dedyn.io``. Comandos:

  tudo DOMINIO              pede o token do deSEC (sem eco, nunca gravado), cria os
                            registos "antes", verifica o domínio, scan, corrige, scan
                            outra vez e guarda os relatórios
  limpar DOMINIO            pede o token e repõe os registos como estavam antes do tudo
  registar DOMINIO          só regista e espera que publiques o TXT à mão
  scan DOMINIO [NOME ...]   só um scan (por omissão aos nomes www, alvo e antigo)

Corre como root (lê a chave do IdP do laboratório em secrets/lab). Fala só com a API
local do laboratório (127.0.0.1:8000) e com a API do deSEC. Use apenas com domínios seus.
"""

from __future__ import annotations

import getpass
import json
import os
import pwd
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_e2e import API, wait_api
from lab_support import token

STATE = Path(__file__).resolve().parents[2] / "secrets" / "lab" / "pentest.json"
USER = "admin-a"
VERIFY_WAIT = 30 * 60
SCAN_WAIT = 30 * 60
# O resolver da zona de scan guarda respostas no máximo 300 s (cache-max-ttl).
CACHE_WAIT = int(os.environ.get("PERIMETRO_CACHE_WAIT", "330"))
DEFAULT_NAMES = ("www", "alvo", "antigo")
DESEC = "https://desec.io/api/v1"
TTL = 3600

# Registos de propósito fracos (o "antes") e a correção (o "depois"). Um domínio que não
# envia email: SPF e DMARC devem recusar tudo. ?all em vez de +all: também é permissivo
# para o Perímetro, mas não autoriza terceiros a enviar email em nome do domínio.
# antigo aponta para .invalid (RFC 2606): ninguém o pode registar, não há takeover real.
ANTES = [
    {"subname": "", "type": "TXT", "ttl": TTL, "records": ['"v=spf1 ?all"']},
    {"subname": "_dmarc", "type": "TXT", "ttl": TTL, "records": ['"v=DMARC1; p=none"']},
    {
        "subname": "antigo",
        "type": "CNAME",
        "ttl": TTL,
        "records": ["app-desligada.exemplo.invalid."],
    },
]
DEPOIS = [
    {"subname": "", "type": "TXT", "ttl": TTL, "records": ['"v=spf1 -all"']},
    {
        "subname": "_dmarc",
        "type": "TXT",
        "ttl": TTL,
        "records": ['"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"'],
    },
    {"subname": "", "type": "CAA", "ttl": TTL, "records": ['0 issue "letsencrypt.org"']},
    {"subname": "antigo", "type": "CNAME", "records": []},
]


# --- Perímetro (API local do laboratório) --------------------------------------------


def _h() -> dict[str, str]:
    return {"Authorization": f"Bearer {token(USER)}"}


def _org() -> str:
    if not STATE.exists():
        raise SystemExit("Falta o laboratório: corre primeiro deploy/lab/pentest.sh up")
    return str(json.loads(STATE.read_text())["org_a"])


def _domain(c: httpx.Client, org: str, name: str) -> dict[str, Any] | None:
    r = c.get(f"/v1/orgs/{org}/domains", headers=_h())
    r.raise_for_status()
    for d in r.json():
        if d["name"] == name:
            return dict(d)
    return None


def _ensure_domain(c: httpx.Client, org: str, name: str) -> dict[str, Any]:
    d = _domain(c, org, name)
    if d is None:
        r = c.post(f"/v1/orgs/{org}/domains", json={"name": name}, headers=_h())
        if r.status_code != 201:
            raise SystemExit(f"O Perímetro recusou o domínio ({r.status_code}): {r.text}")
        d = dict(r.json())
    return d


def _wait_verified(c: httpx.Client, org: str, d: dict[str, Any]) -> None:
    print("À espera do TXT (consulto a cada 30 s, até 30 min). Ctrl+C para parar.")
    deadline = time.monotonic() + VERIFY_WAIT
    while time.monotonic() < deadline:
        r = c.post(f"/v1/orgs/{org}/domains/{d['id']}/verify", headers=_h())
        if r.status_code == 200 and r.json().get("status") == "verified":
            print(f"{d['name']} verificado.")
            return
        body = r.json() if r.content else {}
        result = body.get("result") or body.get("detail") or r.status_code
        print(f"  ainda não ({result})", flush=True)
        time.sleep(30)
    raise SystemExit("O TXT não apareceu em 30 min. Confirma o registo no deSEC.")


def registar(name: str) -> None:
    org = _org()
    wait_api()
    with httpx.Client(base_url=API, timeout=30) as c:
        d = _ensure_domain(c, org, name)
        if d["status"] == "verified":
            print(f"{name} já está verificado.")
            return
        subname = d["txt_record_name"].removesuffix("." + name)
        print(
            "\nPublica este registo no deSEC (Add record set):\n"
            f"  Tipo:    TXT\n  Subnome: {subname}\n  TTL:     {TTL}\n"
            f"  Valor:   {d['txt_record_value']}\n"
            "(no painel web, sem aspas; se o painel recusar, entre aspas)\n"
        )
        _wait_verified(c, org, d)


def _base_dir() -> Path:
    home = Path.home()
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        home = Path(pwd.getpwnam(sudo_user).pw_dir)
    return home / "perimetro-resultados" / datetime.now().strftime("%Y%m%d-%H%M%S")


def _give_back(path: Path) -> None:
    """Os ficheiros ficam do utilizador que chamou o sudo, não do root."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid):
        return
    paths = [p for p in path.parents if p.name == "perimetro-resultados"]
    top = paths[0] if paths else path
    for p in (top, *top.rglob("*")):
        os.chown(p, int(uid), int(gid))


def _save(c: httpx.Client, org: str, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for path, file in (
        ("findings.csv", "achados.csv"),
        ("report.pdf", "relatorio-tecnico.pdf"),
        ("report-executivo.pdf", "relatorio-executivo.pdf"),
    ):
        r = c.get(f"/v1/orgs/{org}/{path}", headers=_h(), timeout=120)
        if r.status_code == 200:
            (out / file).write_bytes(r.content)
            print(f"  {out / file}")
        else:
            print(f"  {file}: erro {r.status_code}")
    _give_back(out)


def _run_scan(c: httpx.Client, org: str, name: str, hosts: list[str], out: Path) -> None:
    d = _domain(c, org, name)
    if d is None or d["status"] != "verified":
        raise SystemExit(f"{name} não está verificado: corre primeiro 'registar'.")
    r = c.post(
        f"/v1/orgs/{org}/scans", json={"domain_id": d["id"], "hostnames": hosts}, headers=_h()
    )
    if r.status_code != 202:
        raise SystemExit(f"Scan recusado ({r.status_code}): {r.text}")
    job = r.json()
    print(f"Scan {job['id']} pedido para: {', '.join(hosts)}")
    deadline = time.monotonic() + SCAN_WAIT
    while time.monotonic() < deadline:
        job = c.get(f"/v1/orgs/{org}/scans/{job['id']}", headers=_h()).json()
        if job["status"] in ("done", "failed"):
            break
        print(f"  {job['status']}...", flush=True)
        time.sleep(15)
    print(f"Estado: {job['status']} {job.get('reason') or ''}".rstrip())
    for step in job.get("steps", []):
        print(f"  passo {step['tool']}: {step['status']} {step.get('reason') or ''}".rstrip())
    if job["status"] == "failed":
        print("  (sem alvos web é normal: os achados de DNS e email ficam na mesma)")

    findings = c.get(f"/v1/orgs/{org}/findings?limit=500", headers=_h()).json()
    still_open = [f for f in findings if f["status"] != "corrigido"]
    print(f"\nAchados em aberto ({len(still_open)}):")
    for f in sorted(still_open, key=lambda f: (f["tier"], f["hostname"])):
        where = f["hostname"] + (f":{f['port']}" if f["port"] else "")
        print(f"  {f['tier']}  {f['rule'] or f['cve']:<32} {where}")

    ch = c.get(f"/v1/orgs/{org}/scans/{job['id']}/changes", headers=_h()).json()
    print(
        f"\nDesde o scan anterior: {ch['novos']} novos, {ch['corrigidos']} corrigidos, "
        f"{ch['reabertos']} reabertos"
    )
    for x in ch["changes"]:
        print(f"  {x['kind']:<9} {x['tier']}  {x['rule'] or x['cve']}  {x['hostname']}")
    print("\nRelatórios:")
    _save(c, org, out)


def _hosts(name: str, names: list[str] | tuple[str, ...]) -> list[str]:
    return [n if n.endswith(name) else f"{n}.{name}" for n in names]


def scan(name: str, names: list[str]) -> None:
    org = _org()
    wait_api()
    with httpx.Client(base_url=API, timeout=30) as c:
        _run_scan(c, org, name, _hosts(name, names or DEFAULT_NAMES), _base_dir())


# --- Fusão com o que já existe no DNS ------------------------------------------------
#
# O PATCH em lote do deSEC substitui o RRset inteiro. Por isso nunca se envia um conjunto
# tal como está em ANTES/DEPOIS: junta-se ao que o domínio já tem (outros TXT da raiz,
# como verificações de outros serviços, e outros CAA ficam), e o que não é deste script
# (um DMARC ou um CNAME "antigo" já existentes) trava o script em vez de ser apagado.

Rrsets = dict[tuple[str, str], list[str]]


class DnsConflictError(Exception):
    """Um registo que o script precisa de mudar já existe e não foi criado por ele."""


def _ours(subname: str, rtype: str) -> set[str]:
    return {
        v
        for rr in (*ANTES, *DEPOIS)
        if rr["subname"] == subname and rr["type"] == rtype
        for v in rr["records"]
    }


def _is_spf(value: str) -> bool:
    return value.strip('"').strip().lower().startswith("v=spf1")


def merge_rrsets(existing: Rrsets, wanted: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Converte o que o script quer no PATCH que preserva o resto do domínio.

    Regras: no TXT da raiz só se troca o SPF, e só se for do próprio script ou não
    existir (os outros TXT ficam); no
    ``_perimetro-verify`` acrescenta-se o valor; no CAA acrescenta-se; ``_dmarc`` e
    ``antigo`` só se mudam ou apagam se estiverem vazios ou tiverem valores do próprio
    script. Caso contrário, levanta DnsConflictError.
    """
    out: list[dict[str, Any]] = []
    for rr in wanted:
        key = (rr["subname"], rr["type"])
        current = list(existing.get(key, []))
        records: list[str] = list(rr["records"])
        if key == ("", "TXT"):
            # Um SPF real do domínio nunca é trocado pelo "?all" de demonstração.
            foreign = [v for v in current if _is_spf(v) and v not in _ours(*key)]
            records = [v for v in current if not _is_spf(v)] + records
        elif rr["type"] == "CAA" or key[0] == "_perimetro-verify":
            foreign = []
            records = current + [v for v in records if v not in current]
        else:
            foreign = [v for v in current if v not in _ours(*key)]
        if foreign:
            host = rr["subname"] or "(raiz)"
            raise DnsConflictError(
                f"{rr['type']} {host} já existe com {foreign}: não foi criado por este "
                "script e não o vou alterar. Usa outro domínio ou apaga-o tu."
            )
        if records == current:
            continue
        item = {**rr, "records": records}
        if records and "ttl" not in item:
            item["ttl"] = TTL
        out.append(item)
    return out


def restore_rrsets(snapshot: Rrsets, existing: Rrsets) -> list[dict[str, Any]]:
    """PATCH que repõe cada RRset tocado no estado guardado antes da 1.ª alteração."""
    out: list[dict[str, Any]] = []
    for (subname, rtype), records in sorted(snapshot.items()):
        if existing.get((subname, rtype), []) == records:
            continue
        item: dict[str, Any] = {"subname": subname, "type": rtype, "records": records}
        if records:
            item["ttl"] = TTL
        out.append(item)
    return out


def _snapshot_path(name: str) -> Path:
    # Fora de secrets/lab: tem de sobreviver a um pentest.sh down/up entre "tudo" e "limpar".
    return _base_dir().parent / f".estado-dns-{name}.json"


def _save_snapshot(name: str, existing: Rrsets, keys: set[tuple[str, str]]) -> None:
    """Guarda (uma vez) o estado original dos RRsets que o script vai tocar."""
    path = _snapshot_path(name)
    saved: dict[str, list[str]] = json.loads(path.read_text()) if path.exists() else {}
    for subname, rtype in keys:
        saved.setdefault(f"{subname}|{rtype}", existing.get((subname, rtype), []))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(saved, indent=2, sort_keys=True) + "\n")


def _load_snapshot(name: str) -> Rrsets | None:
    path = _snapshot_path(name)
    if not path.exists():
        return None
    raw: dict[str, list[str]] = json.loads(path.read_text())
    return {tuple(k.split("|", 1)): v for k, v in raw.items()}  # type: ignore[misc]


# --- deSEC ---------------------------------------------------------------------------


def _desec_client(*, manual_ok: bool = False) -> httpx.Client | None:
    print("Token da API do deSEC (não aparece no ecrã e não fica gravado).")
    if manual_ok:
        print("Sem deSEC (outro serviço de DNS)? Carrega só em Enter: mostro os registos.")
    secret = getpass.getpass("> ").strip()
    if not secret:
        if manual_ok:
            return None
        raise SystemExit("Sem token.")
    return httpx.Client(
        base_url=os.environ.get("PERIMETRO_DESEC_URL", DESEC),
        headers={"Authorization": f"Token {secret}"},
        timeout=30,
        follow_redirects=False,
    )


def _desec_check(dc: httpx.Client | None, name: str) -> None:
    if dc is None:
        return
    r = dc.get(f"/domains/{name}/")
    if r.status_code == 200:
        return
    if r.status_code == 401:
        raise SystemExit("O deSEC recusou o token (401). Cria outro no painel do deSEC.")
    if r.status_code == 404:
        raise SystemExit(f"{name} não existe nesta conta do deSEC. Confirma o nome.")
    raise SystemExit(f"deSEC respondeu {r.status_code}: {r.text[:300]}")


def _desec_rrsets(dc: httpx.Client, name: str) -> Rrsets:
    r = dc.get(f"/domains/{name}/rrsets/")
    if r.status_code != 200:
        raise SystemExit(f"deSEC respondeu {r.status_code} ao ler os registos: {r.text[:300]}")
    return {(x["subname"], x["type"]): list(x["records"]) for x in r.json()}


def _confirm(question: str) -> None:
    if os.environ.get("PERIMETRO_SIM") == "1":  # só para testes automáticos
        return
    if input(f"{question} [s/N] ").strip().lower() not in ("s", "sim"):
        raise SystemExit("Parado: nada foi alterado nesta fase.")


def _desec_patch(dc: httpx.Client | None, name: str, rrsets: list[dict[str, Any]]) -> None:
    if dc is None:
        print("\nNo teu serviço de DNS, cria, altera ou apaga estes registos (TTL o mais baixo")
        print("que o serviço deixar; os TXT sem aspas, a não ser que o serviço as peça).")
        print("Não apagues outros TXT que já lá estejam (só troca o que começa por v=spf1):")
        _show(rrsets, name)
        input("Enter quando estiverem feitos... ")
        return
    existing = _desec_rrsets(dc, name)
    try:
        patch = merge_rrsets(existing, rrsets)
    except DnsConflictError as exc:
        raise SystemExit(str(exc)) from None
    if not patch:
        print("  (nada a mudar)")
        return
    _save_snapshot(name, existing, {(rr["subname"], rr["type"]) for rr in patch})
    print("  Vai ficar assim no deSEC (o resto do domínio não muda):")
    _show(patch, name)
    _confirm("  Aplicar?")
    r = dc.patch(f"/domains/{name}/rrsets/", json=patch)
    if r.status_code != 200:
        raise SystemExit(f"deSEC recusou os registos ({r.status_code}): {r.text[:500]}")


def _show(rrsets: list[dict[str, Any]], name: str) -> None:
    for rr in rrsets:
        host = f"{rr['subname']}.{name}" if rr["subname"] else name
        shown = [v[1:-1] if rr["type"] == "TXT" and v.startswith('"') else v for v in rr["records"]]
        value = ", ".join(shown) if shown else "(apagar)"
        print(f"  {rr['type']:<5} {host}  {value}")


def _pause(seconds: int, why: str) -> None:
    print(f"\nA esperar {seconds // 60} min e {seconds % 60} s: {why}", flush=True)
    time.sleep(seconds)


def tudo(name: str) -> None:
    org = _org()
    wait_api()
    out = _base_dir()
    hosts = _hosts(name, ("antigo",))
    dc = _desec_client(manual_ok=True)
    with httpx.Client(base_url=API, timeout=30) as c:
        _desec_check(dc, name)
        print(f"\n1/6  DNS: registos do 'antes' em {name}")
        _desec_patch(dc, name, ANTES)

        print("\n2/6  Perímetro: registar e verificar o domínio")
        d = _ensure_domain(c, org, name)
        if d["status"] != "verified":
            subname = d["txt_record_name"].removesuffix("." + name)
            value = f'"{d["txt_record_value"]}"'
            txt = [{"subname": subname, "type": "TXT", "ttl": TTL, "records": [value]}]
            _desec_patch(dc, name, txt)
            print(f"  TXT {d['txt_record_name']} pedido")
            _wait_verified(c, org, d)
        else:
            print("  já estava verificado")

        _pause(CACHE_WAIT, "o resolver do Perímetro pode ter guardado respostas antigas")
        print("\n3/6  Scan 'antes'")
        _run_scan(c, org, name, hosts, out / "antes")

        print(f"\n4/6  DNS: correção em {name}")
        _desec_patch(dc, name, DEPOIS)

        _pause(CACHE_WAIT, "o resolver do Perímetro ainda tem as respostas do 'antes'")
        print("\n5/6  Scan 'depois'")
        _run_scan(c, org, name, hosts, out / "depois")
    if dc is not None:
        dc.close()

    print(
        "\n6/6  Pronto. Relatórios em:\n"
        f"  {out / 'antes'}\n  {out / 'depois'}\n"
        f"Para limpar: sudo bash deploy/lab/tudo.sh {name} limpar"
    )


def limpar(name: str) -> None:
    snapshot = _load_snapshot(name)
    if snapshot is None:
        raise SystemExit(
            f"Não há estado guardado para {name} (o 'tudo' não alterou nada aqui). Nada a repor."
        )
    dc = _desec_client()
    if dc is None:  # sem manual_ok, nunca acontece
        raise SystemExit("Sem token.")
    with dc:
        _desec_check(dc, name)
        patch = restore_rrsets(snapshot, _desec_rrsets(dc, name))
        if patch:
            print("Repor o estado de antes do 'tudo':")
            _show(patch, name)
            _confirm("Aplicar?")
            r = dc.patch(f"/domains/{name}/rrsets/", json=patch)
            if r.status_code != 200:
                raise SystemExit(f"deSEC recusou ({r.status_code}): {r.text[:500]}")
    _snapshot_path(name).unlink()
    print(
        "Registos repostos como estavam. Falta: apagar o token e, se quiseres, o domínio e a "
        "conta no painel do deSEC."
    )


def main(argv: list[str]) -> int:
    commands = {"tudo": tudo, "limpar": limpar, "registar": registar}
    if len(argv) == 2 and argv[0] in commands:
        commands[argv[0]](argv[1].strip().lower().rstrip("."))
        return 0
    if len(argv) >= 2 and argv[0] == "scan":
        scan(argv[1].strip().lower().rstrip("."), argv[2:])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
