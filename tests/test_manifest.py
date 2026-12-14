import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from perimetro.core import manifest as m
from perimetro.core.errors import ManifestError
from perimetro.core.netpolicy import AuthorizationState as S

KEY = m.SigningKey("orq-2026-12", Ed25519PrivateKey.generate())
PUB = {"orq-2026-12": KEY.private_key.public_key()}
NOW = datetime(2026, 12, 14, 18, 0, tzinfo=UTC)


def target(**kw):
    base = dict(
        hostname="www.exemplo.pt",
        ip="81.92.200.10",
        state=S.ACTIVE,
        tools=(m.Tool.NMAP, m.Tool.HTTPX),
    )
    base.update(kw)
    return m.Target(**base)


def build(**kw):
    base = dict(
        key_id="orq-2026-12",
        job_id=str(uuid.uuid4()),
        org_id=str(uuid.uuid4()),
        scope="exemplo.pt",
        targets=[target()],
        now=NOW,
    )
    base.update(kw)
    return m.build_manifest(**base)


def test_roundtrip_and_replay():
    store = m.MemoryNonceStore()
    token = m.sign(build(), KEY)
    got = m.verify(token, PUB, store, now=NOW + timedelta(minutes=1))
    assert got.allows("www.exemplo.pt", "81.92.200.10", m.Tool.NMAP)
    assert not got.allows("www.exemplo.pt", "81.92.200.11", m.Tool.NMAP)
    assert not got.allows("www.exemplo.pt", "81.92.200.10", m.Tool.NUCLEI)
    with pytest.raises(ManifestError, match="replay"):
        m.verify(token, PUB, store, now=NOW + timedelta(minutes=2))


def test_processor_can_check_without_consuming():
    store = m.MemoryNonceStore()
    token = m.sign(build(), KEY)
    m.verify(token, PUB, store, now=NOW, consume=False)
    m.verify(token, PUB, store, now=NOW)  # o worker ainda consegue consumir


def test_wrong_key_rejected():
    token = m.sign(build(), m.SigningKey("orq-2026-12", Ed25519PrivateKey.generate()))
    with pytest.raises(ManifestError, match="assinatura"):
        m.verify(token, PUB, m.MemoryNonceStore(), now=NOW)


def test_tampered_payload_rejected():
    token = m.sign(build(), KEY)
    kid, payload, sig = token.split(".")
    data = json.loads(m._b64d(payload))
    data["targets"][0]["ip"] = "8.8.8.8"
    forged = (
        kid
        + "."
        + m._b64e(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
        + "."
        + sig
    )
    with pytest.raises(ManifestError, match="assinatura"):
        m.verify(forged, PUB, m.MemoryNonceStore(), now=NOW)


def test_expired_and_future():
    token = m.sign(build(ttl=timedelta(minutes=10)), KEY)
    with pytest.raises(ManifestError, match="expirado"):
        m.verify(token, PUB, m.MemoryNonceStore(), now=NOW + timedelta(minutes=11))
    with pytest.raises(ManifestError, match="futuro"):
        m.verify(token, PUB, m.MemoryNonceStore(), now=NOW - timedelta(minutes=5))


def test_ttl_capped():
    with pytest.raises(ValidationError):
        build(ttl=timedelta(hours=3))


@pytest.mark.parametrize(
    "bad", ["", "a.b", "orq-2026-12.b.c", "x" * 600_000, "!!!.!!!.!!!", "orq-2026-12.!!!.!!!", 42]
)
def test_garbage_tokens(bad):
    with pytest.raises(ManifestError):
        m.verify(bad, PUB, m.MemoryNonceStore(), now=NOW)


def test_passive_target_cannot_have_active_tools():
    with pytest.raises(ValidationError):
        target(state=S.PASSIVE, tools=(m.Tool.NMAP,))


def test_none_state_not_allowed():
    with pytest.raises(ValidationError):
        target(state=S.NONE, tools=(m.Tool.HTTPX,))


def test_target_outside_scope_rejected():
    with pytest.raises(ValidationError):
        build(targets=[target(hostname="www.outro.pt")])


def test_private_ip_rejected_outside_lab():
    with pytest.raises(ValidationError):
        build(targets=[target(ip="10.0.0.5")])
    assert build(targets=[target(ip="10.0.0.5")], lab_mode=True).lab_mode


def test_non_canonical_values_rejected():
    with pytest.raises(ValidationError):
        target(hostname="WWW.exemplo.pt")
    with pytest.raises(ValidationError):
        target(ip="2a00:1450:4003:080f::200e")


@pytest.mark.parametrize("scope", ["gov.pt", "Exemplo.pt", "foo.local"])
def test_scope_must_be_registrable_and_normalized(scope):
    with pytest.raises(ValidationError):
        build(scope=scope, targets=[target(hostname="www.gov.pt")])


def test_unknown_or_revoked_key_rejected():
    token = m.sign(build(), KEY)
    with pytest.raises(ManifestError, match="desconhecida ou revogada"):
        m.verify(token, {}, m.MemoryNonceStore(), now=NOW)


def test_key_rotation_accepts_both_keys():
    new = m.SigningKey("orq-2027-01", Ed25519PrivateKey.generate())
    ring = {**PUB, "orq-2027-01": new.private_key.public_key()}
    m.verify(m.sign(build(), KEY), ring, m.MemoryNonceStore(), now=NOW)
    m.verify(m.sign(build(key_id="orq-2027-01"), new), ring, m.MemoryNonceStore(), now=NOW)


def test_key_id_header_swap_rejected():
    # Um token assinado pela chave A com o cabeçalho trocado para a chave B falha.
    other = m.SigningKey("orq-2027-01", Ed25519PrivateKey.generate())
    ring = {**PUB, "orq-2027-01": other.private_key.public_key()}
    _, payload, sig = m.sign(build(), KEY).split(".")
    with pytest.raises(ManifestError):
        m.verify(f"orq-2027-01.{payload}.{sig}", ring, m.MemoryNonceStore(), now=NOW)


def test_sign_with_mismatched_key_refused():
    with pytest.raises(ManifestError):
        m.sign(build(key_id="outra-chave"), KEY)


@pytest.mark.parametrize(
    "kw",
    [
        dict(rate_pps=0),
        dict(rate_pps=301),
        dict(top_ports=1001),
        dict(nuclei_tags=("dos",)),
        dict(nuclei_tags=()),
        dict(nuclei_tags=("cve", "cve")),
        dict(nuclei_templates_version="latest"),
    ],
)
def test_parameter_caps(kw):
    with pytest.raises(ValidationError):
        m.ScanParameters(**kw)


@pytest.mark.parametrize("kid", ["", "A", "x" * 40, "a.b", "../k"])
def test_invalid_key_ids(kid):
    with pytest.raises(ValueError):
        m.SigningKey(kid, Ed25519PrivateKey.generate())
