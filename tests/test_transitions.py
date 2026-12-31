"""NIST's transition dates: the table in the code against the data file NIST publishes, and which date an asset gets."""

from __future__ import annotations

import json
from datetime import date, timedelta

import pytest

from keycensus.analysis import transitions as T
from keycensus.model import KIND_PROTOCOL

from .conftest import FIXTURES, make_asset

NIST = json.loads((FIXTURES / "nist" / "crypto-status-public-key.json").read_text())
APPLY = {"sign", "ke-initiate"}  # new use, as opposed to verifying or recomputing
ALGORITHM = {"ecdsa": "EC", "ecdh": "EC", "dsa": "DSA", "ffdh": "DH", "rsassa-pss": "RSA", "rsa-oaep": "RSA",
             "rsa-kas": "RSA"}  # fmt: skip


def _cases():
    """(id, algorithm, size, curve, NIST's timeline) for every new-use row of NIST's file."""
    for r in NIST["records"]:
        for s in r["status"]:
            if not APPLY & set(s["uses"]):
                continue
            par = s.get("parameters") or {}
            if "FIPS 186-type" in (par.get("domain_parameters") or []):
                continue  # not visible on a key; the IKE groups are below
            for curve in par.get("curve") or [None]:
                alg = {"edwards25519": "Ed25519", "edwards448": "Ed448"}.get(curve) or ALGORITHM[r["id"]]
                bits = par.get("modulus_bits") or par.get("p_bits") or {}
                size = bits.get("gte") or (bits["lt"] - 1 if "lt" in bits else None)
                yield pytest.param(alg, size, None if alg.startswith("Ed") else curve, s["timeline"],
                                   id=f"{r['id']}-{curve or size}")  # fmt: skip


@pytest.mark.parametrize("alg,size,curve,timeline", list(_cases()))
def test_the_table_agrees_with_nists_data(alg, size, curve, timeline):
    t = T.for_algorithm(alg, size, curve)
    starts = {step["status"]: step.get("from") for step in timeline}

    def last_day_before(status):
        return date.fromisoformat(starts[status]) - timedelta(days=1) if starts[status] else None

    assert t.disallowed_after == last_day_before("disallowed")
    if "deprecated" in starts:
        assert t.deprecated_after == last_day_before("deprecated")
    assert t.named


def test_the_cases_cover_what_nist_lists():
    ids = [c.id for c in _cases()]
    assert len(ids) > 30 and {"ecdsa-P-256", "ecdh-P-384", "eddsa-edwards25519", "ffdh-2048"} <= set(ids)


@pytest.mark.parametrize(
    "name,group",
    [
        ("x25519", "curve-under-384"),
        ("curve25519-sha256@libssh.org", "curve-under-384"),
        ("ecdh-sha2-nistp256", "curve-under-384"),
        ("secp256r1", "curve-under-384"),
        ("ecp256", "curve-under-384"),
        ("ecdh-sha2-nistp384", "classical"),
        ("ecp521", "classical"),
        ("ecdh-p384", "classical"),
        ("x448", "classical"),
        ("ffdhe2048", "classical"),
        ("modp3072", "classical"),
        ("diffie-hellman-group14-sha256", "classical"),
        ("diffie-hellman-group1-sha1", "disallowed"),
        ("modp1024", "disallowed"),
        ("modp2048s256", "disallowed"),
        ("X25519MLKEM768", None),
        ("curve25519+ml-kem-768", None),
        ("sntrup761x25519-sha512", None),
        ("something-else", None),
        (None, None),
    ],
)
def test_key_exchange_names(name, group):
    t = T.for_key_exchange(name)
    assert (t.group if t else None) == group


def test_curves_nist_does_not_name_are_dated_by_size_and_say_so():
    for alg, curve in (("X25519", None), ("EC", "secp256k1"), ("EC", "brainpoolP256r1")):
        t = T.for_algorithm(alg, None, curve)
        assert t.group == "curve-under-384" and not t.named and t.note.startswith("NIST does not name it")
    assert T.for_algorithm("EC", None, "brainpoolP384r1").group == "classical"
    assert T.for_algorithm("EC", None, "secp192r1").disallowed_now
    assert T.for_algorithm("EC", None, "1.2.840.10045.3.1.7") is None  # an OID is not a size
    assert T.for_algorithm("EC") is None and T.for_algorithm("AES", 256) is None


def test_a_composite_key_and_an_endpoint():
    assert T.for_asset(make_asset(algorithm="ML-DSA", key_size=65, extra={"composite": "Ed25519"})) is None
    ep = make_asset(kind=KIND_PROTOCOL, protocol="TLS", key_exchange="x25519")
    assert T.is_small_curve(ep)
    assert T.SMALL_CURVE.phrase == "deprecated now, disallowed after 2027"
    assert T.CLASSICAL.phrase == "deprecated after 2028, disallowed after 2032"
