"""deploy/tests/dominio_real.py não estraga o DNS que o domínio já tem.

O PATCH em lote do deSEC substitui o RRset inteiro: estes testes garantem que o script
junta o que quer ao que existe, recusa mexer no que não é dele e que o "limpar" deixa o
domínio exatamente como estava.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy" / "tests"))
import dominio_real as dr

ROOT = ("", "TXT")
OUTROS_TXT = ['"google-site-verification=abc"', '"MS=ms123"']


def _apply(state: dr.Rrsets, patch: list[dict[str, Any]]) -> dr.Rrsets:
    """O que o deSEC faz a um PATCH em lote: cada RRset enviado substitui o anterior."""
    new = dict(state)
    for rr in patch:
        key = (rr["subname"], rr["type"])
        if rr["records"]:
            new[key] = list(rr["records"])
        else:
            new.pop(key, None)
    return new


def test_outros_txt_da_raiz_ficam() -> None:
    patch = dr.merge_rrsets({ROOT: OUTROS_TXT}, dr.ANTES)
    raiz = next(rr for rr in patch if (rr["subname"], rr["type"]) == ROOT)
    assert raiz["records"][: len(OUTROS_TXT)] == OUTROS_TXT
    assert '"v=spf1 ?all"' in raiz["records"]


def test_spf_real_do_dominio_trava_o_script() -> None:
    with pytest.raises(dr.DnsConflictError, match="v=spf1 include"):
        dr.merge_rrsets({ROOT: ['"v=spf1 include:_spf.google.com -all"']}, dr.ANTES)


def test_spf_do_proprio_script_e_trocado() -> None:
    state = _apply({ROOT: OUTROS_TXT}, dr.merge_rrsets({ROOT: OUTROS_TXT}, dr.ANTES))
    raiz = next(
        rr for rr in dr.merge_rrsets(state, dr.DEPOIS) if (rr["subname"], rr["type"]) == ROOT
    )
    assert raiz["records"] == [*OUTROS_TXT, '"v=spf1 -all"']


@pytest.mark.parametrize(
    ("key", "valor"),
    [(("_dmarc", "TXT"), '"v=DMARC1; p=reject; rua=mailto:x@y.pt"'), (("antigo", "CNAME"), "x.")],
)
def test_dmarc_ou_cname_alheios_travam(key: tuple[str, str], valor: str) -> None:
    with pytest.raises(dr.DnsConflictError):
        dr.merge_rrsets({key: [valor]}, dr.ANTES)


def test_caa_e_verificacao_acrescentam() -> None:
    caa = ['0 issue "pki.goog"']
    patch = dr.merge_rrsets({("", "CAA"): caa}, dr.DEPOIS)
    assert next(rr for rr in patch if rr["type"] == "CAA")["records"] == [
        *caa,
        '0 issue "letsencrypt.org"',
    ]
    outro = ['"perimetro-verify=de-outra-organizacao"']
    meu = [{"subname": "_perimetro-verify", "type": "TXT", "ttl": 3600, "records": ['"x"']}]
    assert dr.merge_rrsets({("_perimetro-verify", "TXT"): outro}, meu)[0]["records"] == [
        *outro,
        '"x"',
    ]


def test_tudo_e_limpar_deixam_o_dominio_como_estava(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Percurso do deSEC (fases do tudo e o limpar) contra um deSEC falso em memória."""
    original: dr.Rrsets = {
        ROOT: OUTROS_TXT,
        ("", "CAA"): ['0 issue "pki.goog"'],
        ("www", "A"): ["192.0.2.10"],
    }
    state = dict(original)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal state
        if request.method == "GET" and request.url.path.endswith("/rrsets/"):
            body = [{"subname": s, "type": t, "records": r} for (s, t), r in state.items()]
            return httpx.Response(200, json=body)
        if request.method == "GET":
            return httpx.Response(200, json={"name": "x.example"})
        if request.method == "PATCH":
            state = _apply(state, json.loads(request.content))
            return httpx.Response(200, json=[])
        return httpx.Response(405)

    def new_client(**_: object) -> httpx.Client:
        return httpx.Client(
            base_url="https://desec.test/api/v1", transport=httpx.MockTransport(handler)
        )

    client = new_client()
    monkeypatch.setattr(dr, "_base_dir", lambda: tmp_path / "res" / "agora")
    monkeypatch.setenv("PERIMETRO_SIM", "1")
    monkeypatch.setattr(dr, "_desec_client", new_client)

    verify = [{"subname": "_perimetro-verify", "type": "TXT", "ttl": 3600, "records": ['"t"']}]
    for fase in (dr.ANTES, verify, dr.DEPOIS):
        dr._desec_patch(client, "x.example", fase)
        assert state[ROOT][: len(OUTROS_TXT)] == OUTROS_TXT  # nunca se perdem
    assert state[("www", "A")] == ["192.0.2.10"]
    assert '"v=spf1 -all"' in state[ROOT]

    dr.limpar("x.example")
    assert state == original
    assert not dr._snapshot_path("x.example").exists()
