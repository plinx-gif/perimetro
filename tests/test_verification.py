import dns.exception
import pytest

from perimetro.core.verification import (
    VerificationChallenge,
    VerificationStatus,
    check_challenge,
    new_challenge,
)


def test_new_challenge_is_random_and_normalized():
    a, b = new_challenge("Exemplo.PT"), new_challenge("exemplo.pt")
    assert a.domain == "exemplo.pt"
    assert a.token != b.token
    assert len(a.token) >= 43
    assert a.record_name == "_perimetro-verify.exemplo.pt"


def _lookup(records):
    def fn(name):
        assert name == "_perimetro-verify.exemplo.pt"
        return records

    return fn


CH = VerificationChallenge("exemplo.pt", "tok123")


def test_verified():
    assert (
        check_challenge(CH, _lookup([b"other", b"perimetro-verify=tok123"]))
        is VerificationStatus.VERIFIED
    )


@pytest.mark.parametrize(
    "records",
    [
        [b"perimetro-verify=tok1234"],
        [b"perimetro-verify=tok12"],
        [b"xperimetro-verify=tok123"],
        [b"perimetro-verify=TOK123"],
    ],
)
def test_mismatch_requires_exact_value(records):
    assert check_challenge(CH, _lookup(records)) is VerificationStatus.MISMATCH


def test_missing():
    assert check_challenge(CH, _lookup([])) is VerificationStatus.MISSING


def test_resolver_error_never_verifies():
    def boom(name):
        raise dns.exception.Timeout

    assert check_challenge(CH, boom) is VerificationStatus.ERROR


def test_other_org_token_does_not_verify():
    victim = new_challenge("exemplo.pt")
    attacker = new_challenge("exemplo.pt")
    assert (
        check_challenge(attacker, lambda n: [victim.record_value.encode()])
        is VerificationStatus.MISMATCH
    )
