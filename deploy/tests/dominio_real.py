"""Scan real a um domínio teu, a partir do laboratório de pentest (docs/dominio-real.md).

Corre depois de ``sudo env "PATH=$PATH" bash deploy/lab/pentest.sh up``, como root (lê a
chave do IdP do laboratório em secrets/lab):

  sudo env "PATH=$PATH" python3 -I deploy/tests/dominio_real.py registar DOMINIO
  sudo env "PATH=$PATH" python3 -I deploy/tests/dominio_real.py scan DOMINIO [NOME ...]

``registar`` regista o domínio na organização "Pentest A", mostra o TXT a publicar no
deSEC e fica à espera (até 30 min) que o TXT apareça para o verificar.

``scan`` pede um scan aos nomes indicados (por omissão www, alvo e antigo do domínio),
espera que acabe, mostra os achados, o que mudou desde o scan anterior, e guarda o CSV e
os dois PDF em ~/perimetro-resultados/<data>/ (do utilizador que chamou o sudo).

Só usa a API local do laboratório (127.0.0.1:8000). Use apenas com domínios seus.
"""

from __future__ import annotations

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
DEFAULT_NAMES = ("www", "alvo", "antigo")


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


def registar(name: str) -> None:
    org = _org()
    wait_api()
    with httpx.Client(base_url=API, timeout=30) as c:
        d = _domain(c, org, name)
        if d is None:
            r = c.post(f"/v1/orgs/{org}/domains", json={"name": name}, headers=_h())
            if r.status_code != 201:
                raise SystemExit(f"O Perímetro recusou o domínio ({r.status_code}): {r.text}")
            d = dict(r.json())
        if d["status"] == "verified":
            print(f"{name} já está verificado.")
            return
        subname = d["txt_record_name"].removesuffix("." + name)
        print(
            "\nPublica este registo no deSEC (Add record set):\n"
            f"  Tipo:    TXT\n  Subnome: {subname}\n  TTL:     3600\n"
            f"  Valor:   {d['txt_record_value']}\n"
            "(no painel web, sem aspas; se o painel recusar, entre aspas)\n"
        )
        print("À espera do TXT (consulto a cada 30 s, até 30 min). Ctrl+C para parar.")
        deadline = time.monotonic() + VERIFY_WAIT
        while time.monotonic() < deadline:
            r = c.post(f"/v1/orgs/{org}/domains/{d['id']}/verify", headers=_h())
            if r.status_code == 200 and r.json().get("status") == "verified":
                print(f"\n{name} verificado. Próximo passo: scan.")
                return
            body = r.json() if r.content else {}
            result = body.get("result") or body.get("detail") or r.status_code
            print(f"  ainda não ({result})", flush=True)
            time.sleep(30)
    raise SystemExit("O TXT não apareceu em 30 min. Confirma o subnome e o valor no deSEC.")


def _out_dir() -> Path:
    home = Path.home()
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        home = Path(pwd.getpwnam(sudo_user).pw_dir)
    out = home / "perimetro-resultados" / datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    return out


def _save(c: httpx.Client, org: str, out: Path) -> None:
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
    sudo_uid, sudo_gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid:
        for p in (out, *out.iterdir()):
            os.chown(p, int(sudo_uid), int(sudo_gid))


def scan(name: str, names: list[str]) -> None:
    org = _org()
    wait_api()
    hosts = [n if n.endswith(name) else f"{n}.{name}" for n in (names or DEFAULT_NAMES)]
    with httpx.Client(base_url=API, timeout=30) as c:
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
        print(f"\nEstado: {job['status']} {job.get('reason') or ''}".rstrip())
        for step in job.get("steps", []):
            print(f"  passo {step['tool']}: {step['status']} {step.get('reason') or ''}".rstrip())
        if job["status"] == "failed":
            print("  (sem alvos web é normal: os achados de DNS e email ficam na mesma)")

        findings = c.get(f"/v1/orgs/{org}/findings?limit=500", headers=_h()).json()
        print(f"\nAchados em aberto ({sum(f['status'] != 'corrigido' for f in findings)}):")
        for f in sorted(findings, key=lambda f: (f["tier"], f["hostname"])):
            if f["status"] == "corrigido":
                continue
            where = f["hostname"] + (f":{f['port']}" if f["port"] else "")
            print(f"  {f['tier']}  {f['rule'] or f['cve']:<32} {where}")

        ch = c.get(f"/v1/orgs/{org}/scans/{job['id']}/changes", headers=_h()).json()
        print(
            f"\nDesde o scan anterior: {ch['novos']} novos, {ch['corrigidos']} corrigidos, "
            f"{ch['reabertos']} reabertos"
        )
        for x in ch["changes"]:
            print(f"  {x['kind']:<9} {x['tier']}  {x['rule'] or x['cve']}  {x['hostname']}")

        out = _out_dir()
        print("\nRelatórios:")
        _save(c, org, out)


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "registar":
        registar(argv[1].strip().lower().rstrip("."))
        return 0
    if len(argv) >= 2 and argv[0] == "scan":
        scan(argv[1].strip().lower().rstrip("."), argv[2:])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
