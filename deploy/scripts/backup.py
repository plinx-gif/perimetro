#!/usr/bin/env python3
"""Backups cifrados da base de dados e reposição (ADR 0020).

  python3 deploy/scripts/backup.py criar  FICHEIRO.pbk
  python3 deploy/scripts/backup.py repor  FICHEIRO.pbk CHAVE_PRIVADA.pem BD_NOVA

``criar`` corre o pg_dump dentro do contentor postgres e cifra o fluxo no anfitrião para
a chave pública de backup (secrets/backup-pub.pem). O servidor não consegue ler os
backups que cria: a chave privada (secrets/backup-key.pem, gerada pelo init_secrets.py)
deve sair do servidor para o cofre do operador.

``repor`` decifra com a chave privada e repõe numa base de dados NOVA (nunca por cima da
de produção), com os donos e as permissões originais. Se a decifra falhar a meio, a BD
nova é apagada.

Os comandos docker compose correm em deploy/; para outros ficheiros Compose use a
variável COMPOSE_FILE (por exemplo, o laboratório).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1]
ROOT = DEPLOY.parent
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    load_pem_private_key,
    load_pem_public_key,
)

from perimetro.core.backup_stream import decrypt_stream, encrypt_stream  # noqa: E402

_DB_NAME = re.compile(r"[a-z][a-z0-9_]{2,62}")
PSQL = ["exec", "-T", "postgres"]


def _compose(*args: str) -> list[str]:
    return ["docker", "compose", *args]


def create(out: Path) -> None:
    raw = load_pem_public_key((ROOT / "secrets" / "backup-pub.pem").read_bytes())
    if not isinstance(raw, X25519PublicKey):
        raise SystemExit("a chave pública de backup tem de ser X25519")
    tmp = out.with_name(out.name + ".parcial")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    dump = subprocess.Popen(  # noqa: S603 - argumentos fixos
        _compose(*PSQL, "pg_dump", "-U", "postgres", "-Fc", "-Z", "6", "perimetro"),
        cwd=DEPLOY,
        stdout=subprocess.PIPE,
    )
    if dump.stdout is None:
        raise SystemExit("sem saída do pg_dump")
    try:
        with os.fdopen(fd, "wb") as fh:
            size = encrypt_stream(raw, dump.stdout, fh)
            fh.flush()
            os.fsync(fh.fileno())
        rc = dump.wait(timeout=3600)
    except BaseException:
        dump.kill()
        tmp.unlink(missing_ok=True)
        raise
    if rc != 0:
        tmp.unlink(missing_ok=True)
        raise SystemExit("pg_dump falhou")
    tmp.rename(out)
    print(f"backup criado: {out} ({size} bytes de dump, cifrado)")


def restore(src: Path, key_path: Path, dbname: str) -> None:
    if not _DB_NAME.fullmatch(dbname) or dbname == "perimetro":
        raise SystemExit("indique uma BD nova (minúsculas, sem ser 'perimetro')")
    key = load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, X25519PrivateKey):
        raise SystemExit("a chave privada de backup tem de ser X25519")
    subprocess.run(  # noqa: S603 - nome validado acima
        _compose(*PSQL, "createdb", "-U", "postgres", "-O", "perimetro_owner", dbname),
        cwd=DEPLOY,
        check=True,
    )
    proc = subprocess.Popen(  # noqa: S603 - nome validado acima
        _compose(*PSQL, "pg_restore", "-U", "postgres", "-d", dbname, "--exit-on-error"),
        cwd=DEPLOY,
        stdin=subprocess.PIPE,
    )
    if proc.stdin is None:
        raise SystemExit("sem entrada do pg_restore")
    try:
        with src.open("rb") as fh:
            decrypt_stream(key, fh, proc.stdin)
        proc.stdin.close()
        rc = proc.wait(timeout=3600)
    except BaseException:
        proc.kill()
        _drop(dbname)
        raise
    if rc != 0:
        _drop(dbname)
        raise SystemExit("pg_restore falhou")
    print(f"reposto em {dbname}")


def _drop(dbname: str) -> None:
    subprocess.run(  # noqa: S603 - nome validado em restore()
        _compose(*PSQL, "dropdb", "-U", "postgres", "--if-exists", dbname),
        cwd=DEPLOY,
        check=False,
    )


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "criar":
        create(Path(argv[1]).resolve())
        return 0
    if len(argv) == 4 and argv[0] == "repor":
        restore(Path(argv[1]), Path(argv[2]), argv[3])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
