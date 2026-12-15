"""Lê a saída de ``cosign verify-attestation`` (stdin) e confirma que o predicado
CycloneDX atestado é igual ao SBOM dado. Sai com 1 se não houver atestado ou se
diferir. Usado por verify.sh."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    expected = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    for line in sys.stdin:
        if not line.strip():
            continue
        envelope = json.loads(line)
        statement = json.loads(base64.b64decode(envelope["payload"]))
        if statement.get("predicateType") != "https://cyclonedx.org/bom":
            continue
        if statement.get("predicate") == expected:
            return 0
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
