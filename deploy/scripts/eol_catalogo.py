"""Gera o catálogo de fim de vida (src/perimetro/intel/data/eol.json) a partir dos dados
do endoflife.date num commit fixo (ADR 0047).

    python deploy/scripts/eol_catalogo.py COMMIT [DIR_COM_OS_.md]

Sem DIR, descarrega products/<produto>.md de raw.githubusercontent.com nesse commit. O
catálogo vai no código e é revisto em cada versão: o Perímetro não consulta o
endoflife.date em produção (funciona sem saída para a Internet).
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

PRODUCTS = (
    "nginx",
    "apache-http-server",
    "php",
    "tomcat",
    "mysql",
    "mariadb",
    "postgresql",
    "wordpress",
    "drupal",
    "joomla",
    "nodejs",
    "openssl",
    "jquery",
)
RAW = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/{commit}/products/{p}.md"
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_CYCLE = re.compile(r'^\s*-\s*releaseCycle:\s*"?([0-9][0-9A-Za-z.]*)"?\s*$')
_EOL = re.compile(r"^\s*eol:\s*(\S+)")
_TITLE = re.compile(r"^title:\s*(.+?)\s*$")


def parse(text: str) -> dict[str, object]:
    """Ciclos e datas de fim de vida do ficheiro .md (front matter YAML simples)."""
    title, cycles = "", []
    current: dict[str, object] | None = None
    for line in text.splitlines():
        if not title and (m := _TITLE.match(line)):
            title = m.group(1).strip("\"'")
        if m := _CYCLE.match(line):
            current = {"ciclo": m.group(1), "eol": None}
            cycles.append(current)
        elif current is not None and (m := _EOL.match(line)):
            value = m.group(1)
            # Data ou true/false; "false" é "ainda com suporte".
            current["eol"] = value if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else value == "true"
    if not cycles:
        raise ValueError("sem ciclos")
    return {"nome": title, "ciclos": cycles}


def main(argv: list[str]) -> int:
    commit = argv[0]
    if not _COMMIT.match(commit):
        print("COMMIT tem de ser um SHA completo", file=sys.stderr)
        return 2
    local = Path(argv[1]) if len(argv) > 1 else None
    out: dict[str, object] = {}
    for p in PRODUCTS:
        if local:
            text = (local / f"{p}.md").read_text(encoding="utf-8")
        else:
            url = RAW.format(commit=commit, p=p)
            with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - URL fixo https
                text = r.read().decode("utf-8")
        out[p] = parse(text)
    target = Path(__file__).resolve().parents[2] / "src/perimetro/intel/data/eol.json"
    target.write_text(
        json.dumps({"fonte": f"endoflife.date@{commit}", "produtos": out}, indent=1) + "\n",
        encoding="utf-8",
    )
    print(f"{len(out)} produtos em {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
