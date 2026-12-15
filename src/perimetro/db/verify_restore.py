"""Verificação de uma reposição: as provas de cada organização abrem com a KEK.

  python -m perimetro.db.verify_restore ORG_ID [ORG_ID ...]

Corre no contentor do processador (papel da aplicação, sob RLS, com a KEK), apontado
para a BD reposta (PERIMETRO_DB_NAME). Decifra todas as provas das organizações dadas e
falha se alguma não abrir: um backup sem as chaves de dados certas não serve.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

from perimetro.core.config import db_dsn
from perimetro.core.crypto import load_master_key
from perimetro.db.keys import tenant_cipher
from perimetro.db.session import Database


def verify(db: Database, master_file: Path, kek_id: str, orgs: list[uuid.UUID]) -> int:
    master = load_master_key(kek_id, master_file)
    total = 0
    for org in orgs:
        with db.tenant(org) as conn:
            cipher = tenant_cipher(conn, master, org)
            for row in conn.execute(
                "SELECT id, evidence_enc FROM perimetro.findings WHERE evidence_enc IS NOT NULL"
            ).fetchall():
                blob = row["evidence_enc"]
                if not isinstance(blob, bytes):
                    raise TypeError("prova com tipo inesperado")
                cipher.decrypt("evidence", uuid.UUID(str(row["id"])), blob)
                total += 1
    return total


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    db = Database(db_dsn(), max_size=1)
    db.open()  # as mesmas verificações de RLS forçada que a aplicação faz no arranque
    try:
        n = verify(
            db,
            Path(os.environ["PERIMETRO_KEK_FILE"]),
            os.environ.get("PERIMETRO_KEK_ID", "kek-1"),
            [uuid.UUID(a) for a in argv],
        )
    finally:
        db.close()
    print(f"provas decifradas na BD reposta: {n}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
