"""The `cnsa` pack: CNSA 2.0 and CNSA 1.0 for keys, certificates, endpoints and code, by each kind of system's date."""

from __future__ import annotations

from datetime import date

import pytest

from keycensus.analysis import cnsa
from keycensus.analysis.policy import Policy, evaluate
from keycensus.linking import LinkingError, _risk, link
from keycensus.model import (
    KIND_ALGORITHM,
    KIND_CERTIFICATE,
    KIND_KEY,
    KIND_PROTOCOL,
    Application,
    Inventory,
    SourceResult,
)

from .conftest import make_asset

TODAY = date(2026, 12, 22)


def _key(**kw):
    return make_asset(kind=KIND_KEY, key_type="private-key", source="hsm", source_type="pkcs11",
                      native_id=kw.get("name", "k"), **kw)  # fmt: skip


def _found(assets, today=TODAY, pack="cnsa"):
    return {f.asset_name: f for f in evaluate(assets, Policy.load(pack), today=today) if f.rule_id == cnsa.RULE}


@pytest.mark.parametrize(("kw", "state"), [
    ({"name": "a", "algorithm": "ML-KEM", "key_size": 1024}, None),
    ({"name": "b", "algorithm": "ML-DSA", "key_size": 87}, None),
    ({"name": "c", "algorithm": "AES", "key_size": 256}, None),
    ({"name": "d", "algorithm": "RSA", "key_size": 3072}, cnsa.CNSA1),
    ({"name": "e", "algorithm": "EC", "curve": "P-384", "key_size": 384}, cnsa.CNSA1),
    ({"name": "f", "algorithm": "EC", "curve": "P-256", "key_size": 256}, cnsa.NOT),
    ({"name": "g", "algorithm": "RSA", "key_size": 2048}, cnsa.NOT),
    ({"name": "h", "algorithm": "ML-KEM", "key_size": 768}, cnsa.NOT),
    ({"name": "i", "algorithm": "Ed25519"}, cnsa.NOT),
    ({"name": "j", "algorithm": "AES", "key_size": 128}, cnsa.NOT),
])  # fmt: skip
def test_keys_against_both_suites(kw, state):
    found = _found([_key(**kw)])
    if state is None:
        assert not found
    else:
        f = found[kw["name"]]
        assert f.severity == ("low" if state == cnsa.CNSA1 else "medium")
        assert f.title.startswith("CNSA 1.0, not yet CNSA 2.0" if state == cnsa.CNSA1 else "Not CNSA 2.0")
        assert "assumed" in f.detail and f.controls == ["CNSA-2.0"]


def test_off_in_the_default_pack():
    assert not _found([_key(name="p256", algorithm="EC", curve="P-256", key_size=256)], pack="default")


def test_every_finding_turns_high_after_its_categorys_date():
    k = _key(name="r3072", algorithm="RSA", key_size=3072, tags={"cnsa_category": "networking"})
    assert _found([k])["r3072"].severity == "low"
    after = _found([k], today=date(2031, 1, 1))["r3072"]
    assert after.severity == "high" and "since the end of 2030" in after.title
    assert "assumed" not in after.detail
    general = _key(name="g", algorithm="RSA", key_size=3072)
    assert _found([general], today=date(2031, 1, 1))["g"].severity == "low"  # general: 2033
    assert _found([general], today=date(2034, 1, 1))["g"].severity == "high"


def test_endpoints_and_code():
    tls = make_asset(kind=KIND_PROTOCOL, name="www:443", native_id="w", protocol="TLS", protocol_version="TLSv1.3",
                     key_exchange="X25519MLKEM768", cipher_suites=["TLS_AES_128_GCM_SHA256"], source="t",
                     source_type="tls")  # fmt: skip
    good = make_asset(kind=KIND_PROTOCOL, name="nss:443", native_id="n", protocol="TLS", protocol_version="TLSv1.3",
                      key_exchange="SecP384r1MLKEM1024", cipher_suites=["TLS_AES_256_GCM_SHA384"], source="t",
                      source_type="tls")  # fmt: skip
    vpn = make_asset(kind=KIND_PROTOCOL, name="vpn:500", native_id="v", protocol="IKEv2", key_exchange="ecp384",
                     cipher_suites=["aes-gcm-16-256", "hmac-sha2-384"], source="v", source_type="ike")  # fmt: skip
    code = make_asset(kind=KIND_ALGORITHM, name="SHA-256 in app", native_id="c", algorithm="SHA-256", source="c",
                      source_type="code")  # fmt: skip
    found = _found([tls, good, vpn, code])
    assert set(found) == {"www:443", "vpn:500", "SHA-256 in app"}
    assert "X25519MLKEM768" in found["www:443"].title and "TLS_AES_128_GCM_SHA256" in found["www:443"].title
    assert "SecP384r1MLKEM1024" in found["www:443"].remediation
    assert found["vpn:500"].severity == "low" and "traditional networking equipment" in found["vpn:500"].title
    assert "ke1_mlkem1024" in found["vpn:500"].remediation
    assert "SHA-384 or SHA-512" in found["SHA-256 in app"].remediation


def test_a_certificate_signed_with_sha256():
    cert = make_asset(kind=KIND_CERTIFICATE, name="ca", native_id="ca", algorithm="RSA", key_size=4096,
                      signature_hash="SHA256", source="f", source_type="files")  # fmt: skip
    f = _found([cert])["ca"]
    assert f.title.startswith("Not CNSA 2.0") and "signed with SHA256" in f.title


def test_an_application_declares_its_category():
    k = _key(name="fw-signer", algorithm="EC", curve="P-384", key_size=384)
    inv = Inventory(generated_at=None, sources=[SourceResult(name="hsm", type="pkcs11", assets=[k])])
    policy = Policy.load("cnsa")
    policy.as_of = date(2031, 6, 1)
    inv.findings = evaluate(inv.assets, policy, today=date(2031, 6, 1))
    assert next(f for f in inv.findings if f.rule_id == cnsa.RULE).severity == "low"  # general until 2033
    apps = [Application(name="firmware", risk=_risk({"cnsa_category": "signing"}),
                        uses=[{"name": "fw-signer"}])]  # fmt: skip
    link(inv, apps)
    cnsa.refresh(inv, policy)
    f = next(f for f in inv.findings if f.rule_id == cnsa.RULE)
    assert f.severity == "high" and "software and firmware signing" in f.title and f.fix_owner


def test_a_wrong_category_is_refused():
    with pytest.raises(LinkingError, match="cnsa_category must be one of"):
        _risk({"cnsa_category": "browsers"})
