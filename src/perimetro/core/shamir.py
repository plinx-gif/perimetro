"""Break-glass da KEK: partilha de segredo de Shamir (ADR 0050).

A KEK local (``kek.b64``, 32 bytes) abre todas as provas guardadas. Se o único ficheiro
se perder, perdem-se as provas e os backups; se estiver num só cofre, quem tem esse
cofre tem tudo. Aqui a KEK é dividida em N partes, das quais quaisquer K a reconstroem e
K-1 não dizem nada sobre ela (segurança teórica da informação, não computacional), além
da impressão de 32 bits que todas as partes levam: irrelevante para uma chave aleatória
de 256 bits.

Implementação: polinómios aleatórios de grau K-1 em GF(2^8) (polinómio do AES, 0x11B),
um por byte do segredo; a parte i é o valor dos polinómios em x = i. Coeficientes de
``secrets``. Cada parte leva:

* o mínimo K e o índice i (para não juntar partes de divisões diferentes por engano);
* a impressão da KEK (8 hex do SHA-256): confirma a reconstrução e identifica o conjunto;
* um código de verificação de 4 hex sobre o texto da parte, para apanhar erros de cópia.

Uso (num posto sem rede, ver docs/operacao.md):

    python -m perimetro.core.shamir partir --partes 5 --minimo 3 < kek.b64
    python -m perimetro.core.shamir juntar --saida kek.b64 < partes.txt
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import secrets
import sys
from dataclasses import dataclass

PREFIX = "PERIMETRO-KEK"
MAX_SHARES = 16
SECRET_BYTES = 32


class ShareError(ValueError):
    pass


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    # a^254 = a^-1 em GF(2^8)
    result, base, exp = 1, a, 254
    while exp:
        if exp & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return result


def _eval(coeffs: list[int], x: int) -> int:
    y = 0
    for c in reversed(coeffs):  # Horner
        y = _gf_mul(y, x) ^ c
    return y


def fingerprint(secret: bytes) -> str:
    return hashlib.sha256(b"perimetro-kek\x00" + secret).hexdigest()[:8]


def _check(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()[:4]


@dataclass(frozen=True, slots=True)
class Share:
    threshold: int
    index: int
    fingerprint: str
    data: bytes

    def text(self) -> str:
        payload = base64.b32encode(self.data).decode().rstrip("=")
        body = f"{PREFIX}-{self.threshold}-{self.index}-{self.fingerprint}-{payload}".upper()
        return f"{body}-{_check(body).upper()}"

    @classmethod
    def parse(cls, text: str) -> Share:
        clean = "".join(text.split()).upper()
        parts = clean.split("-")
        if len(parts) != 7 or "-".join(parts[:2]) != PREFIX:
            raise ShareError("formato de parte inválido")
        body, check = clean.rsplit("-", 1)
        if _check(body).upper() != check:
            raise ShareError("código de verificação errado: a parte foi mal copiada")
        _, _, k, i, fp, payload = parts[:6]
        try:
            threshold, index = int(k), int(i)
            data = base64.b32decode(payload + "=" * (-len(payload) % 8))
        except ValueError as exc:
            raise ShareError("parte ilegível") from exc
        if not (2 <= threshold <= MAX_SHARES and 1 <= index <= MAX_SHARES):
            raise ShareError("mínimo ou índice fora do intervalo")
        return cls(threshold, index, fp.lower(), data)


def split(secret: bytes, shares: int, threshold: int) -> list[Share]:
    if not 2 <= threshold <= shares <= MAX_SHARES:
        raise ShareError(f"precisa de 2 <= mínimo <= partes <= {MAX_SHARES}")
    if not secret:
        raise ShareError("segredo vazio")
    polys = [[b, *(secrets.randbelow(256) for _ in range(threshold - 1))] for b in secret]
    fp = fingerprint(secret)
    return [
        Share(threshold, x, fp, bytes(_eval(p, x) for p in polys)) for x in range(1, shares + 1)
    ]


def combine(shares: list[Share]) -> bytes:
    if not shares:
        raise ShareError("sem partes")
    first = shares[0]
    if any(
        (s.threshold, s.fingerprint, len(s.data))
        != (first.threshold, first.fingerprint, len(first.data))
        for s in shares
    ):
        raise ShareError("partes de divisões diferentes")
    unique = {s.index: s for s in shares}
    if len(unique) != len(shares):
        raise ShareError("parte repetida")
    if len(unique) < first.threshold:
        raise ShareError(f"são precisas {first.threshold} partes; há {len(unique)}")
    use = list(unique.values())[: first.threshold]
    secret = bytearray(len(first.data))
    for j, sj in enumerate(use):
        # Lagrange em x = 0: prod(xm / (xm - xj)); em GF(2^8) a subtração é XOR.
        num, den = 1, 1
        for m, sm in enumerate(use):
            if m != j:
                num = _gf_mul(num, sm.index)
                den = _gf_mul(den, sm.index ^ sj.index)
        coef = _gf_mul(num, _gf_inv(den))
        for b in range(len(secret)):
            secret[b] ^= _gf_mul(sj.data[b], coef)
    result = bytes(secret)
    if fingerprint(result) != first.fingerprint:
        raise ShareError("a KEK reconstruída não corresponde à impressão das partes")
    return result


def _read_kek(text: str) -> bytes:
    kek = base64.b64decode(text.strip(), validate=True)
    if len(kek) != SECRET_BYTES:
        raise ShareError("a KEK tem de ter 32 bytes (kek.b64)")
    return kek


def _write_kek(path: str, kek: bytes) -> None:
    """A KEK vai direta para um ficheiro novo só do dono (0400), como o ``kek.b64`` do
    init_secrets; nunca para o terminal, onde ficaria no histórico e nos registos."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as out:
        out.write(base64.b64encode(kek) + b"\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m perimetro.core.shamir")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_split = sub.add_parser("partir", help="lê kek.b64 do stdin e escreve N partes")
    p_split.add_argument("--partes", type=int, required=True)
    p_split.add_argument("--minimo", type=int, required=True)
    p_join = sub.add_parser("juntar", help="lê partes (uma por linha) e cria o ficheiro da KEK")
    p_join.add_argument("--saida", required=True, help="ficheiro novo (criado com 0400)")
    args = parser.parse_args(argv)
    data = sys.stdin.read()
    try:
        if args.cmd == "partir":
            for share in split(_read_kek(data), args.partes, args.minimo):
                sys.stdout.write(share.text() + "\n")
        else:
            shares = [Share.parse(line) for line in data.splitlines() if line.strip()]
            _write_kek(args.saida, combine(shares))
            sys.stdout.write(
                f"KEK reconstruída em {args.saida} (impressão {shares[0].fingerprint})\n"
            )
    except (ShareError, OSError, ValueError) as exc:
        sys.stderr.write(f"erro: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
