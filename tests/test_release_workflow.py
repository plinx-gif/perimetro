"""Workflow de release: assinatura com chave e sem chave (ADR 0023, ADR 0043)."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
RELEASE = ROOT / "deploy/release"


def _steps() -> list[dict[str, object]]:
    return WORKFLOW["jobs"]["release"]["steps"]


def test_oidc_token_only_in_the_release_job() -> None:
    # O token OIDC (que o Fulcio troca por um certificado) só existe no job da release,
    # e o topo do workflow continua só com leitura.
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert WORKFLOW["jobs"]["release"]["permissions"]["id-token"] == "write"
    # Só corre em tags vX.Y.Z: a identidade do certificado é sempre a de uma tag.
    assert WORKFLOW[True]["push"] == {"tags": ["v[0-9]+.[0-9]+.[0-9]+"]}


def test_keyless_signing_comes_after_key_signing_and_is_verified() -> None:
    runs = [str(step.get("run", "")) for step in _steps()]
    order = [
        next(i for i, r in enumerate(runs) if needle in r)
        for needle in (
            "sign.sh",
            "verify.sh ",
            "sign_keyless.sh",
            "verify_keyless.sh",
            "gh release",
        )
    ]
    assert order == sorted(order)


def test_keyless_verification_pins_the_exact_identity_and_needs_rekor() -> None:
    script = (RELEASE / "verify_keyless.sh").read_text(encoding="utf-8")
    assert "--certificate-identity " in script.replace('"', " ")
    assert "regexp" not in script
    assert "insecure-ignore-tlog" not in script
    assert "/.github/workflows/release.yml@refs/tags/$TAG" in script
    assert 'ISSUER="https://token.actions.githubusercontent.com"' in script
    signer = (RELEASE / "sign_keyless.sh").read_text(encoding="utf-8")
    assert "--key" not in signer
    assert "--signing-config" not in signer  # configuração pública do Sigstore (TUF)
