"""NIST's transition dates per algorithm, key size and curve.

On 30 December 2026 NIST replaced the schedule in IR 8547 (deprecated after 2030, disallowed after 2035, for
every quantum-vulnerable algorithm alike) with one that depends on the algorithm and curve. The Cryptographic
Transitions page (https://csrc.nist.gov/projects/crypto-transitions/timelines) says its statuses and dates
supersede those in SP 800-131A and IR 8547. For public-key cryptography:

| Group | Deprecated | Disallowed |
|---|---|---|
| Curves under 384 bits (P-224, P-256, Ed25519, K/B-233, K/B-283) | now | after 2027 |
| RSA from 2048 bits, P-384, P-521, Ed448, safe-prime DH from 2048 bits | after 2028 | after 2032 |
| K/B-409 and K/B-571 | now | after 2032 |
| DSA, DH with FIPS 186-type parameters, RSA and DH under 2048 bits, curves under 224 bits | | already |

"Disallowed" is for new use: verifying a signature, or recomputing a key for data already protected, stays
allowed as legacy use. A classical algorithm can also stay as one half of a hybrid with an approved
post-quantum one.

NIST's page does not name X25519, X448, secp256k1 or Brainpool curves. They are dated here by the size of their
subgroup, the way SP 800-131A Rev. 3 sorts curves, and `Transition.named` is False. That is a reading for
planning; it does not make them approved for FIPS use.

tests/test_transitions.py checks this table against the data file NIST publishes with the page.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import date

from ..model import (
    ALG_DH,
    ALG_DSA,
    ALG_EC,
    ALG_ED448,
    ALG_ED25519,
    ALG_RSA,
    ALG_X448,
    ALG_X25519,
    CryptoAsset,
)

PUBLISHED = date(2026, 12, 30)
URL = "https://csrc.nist.gov/projects/crypto-transitions/timelines"

SMALL_CURVES_DISALLOWED = date(2027, 12, 31)  # last day of new use
CLASSICAL_DEPRECATED = date(2028, 12, 31)
CLASSICAL_DISALLOWED = date(2032, 12, 31)


@dataclass(frozen=True)
class Transition:
    """`deprecated_after` and `disallowed_after` are the last day before the status; None means it applies now."""

    group: str
    deprecated_after: date | None
    disallowed_after: date | None
    named: bool = True  # False: NIST does not name the algorithm; dated by its subgroup size

    @property
    def disallowed_now(self) -> bool:
        return self.disallowed_after is None

    @property
    def phrase(self) -> str:
        """'deprecated now, disallowed after 2027'"""
        if self.disallowed_after is None:
            return "disallowed for new use already"
        dep = f"after {self.deprecated_after.year}" if self.deprecated_after else "now"
        return f"deprecated {dep}, disallowed after {self.disallowed_after.year}"

    @property
    def note(self) -> str:
        if self.named:
            return f"NIST: {self.phrase}."
        return f"NIST does not name it; other curves of its size are {self.phrase}."


SMALL_CURVE = Transition("curve-under-384", None, SMALL_CURVES_DISALLOWED)
CLASSICAL = Transition("classical", CLASSICAL_DEPRECATED, CLASSICAL_DISALLOWED)
BINARY_CURVE = Transition("binary-curve", None, CLASSICAL_DISALLOWED)
DISALLOWED = Transition("disallowed", None, None)

# Pairing-friendly curves. NIST's page does not list them; the joint statement of 30 December 2026 puts
# pairing-based cryptography among the things to mitigate immediately.
PAIRING_CURVES = frozenset({"BLS12-381", "BLS12-377", "BN254"})

_NIST_CURVES = {
    "P-224", "P-256", "P-384", "P-521", "K-233", "K-283", "K-409", "K-571", "B-233", "B-283", "B-409", "B-571",
}  # fmt: skip
_NIST_ALIASES = {
    "secp224r1", "secp256r1", "secp384r1", "secp521r1", "prime256v1", "nistp224", "nistp256", "nistp384", "nistp521",
    "sect233k1", "sect233r1", "sect283k1", "sect283r1", "sect409k1", "sect409r1", "sect571k1", "sect571r1",
}  # fmt: skip


def curve_bits(curve: str | None) -> int | None:
    """Size of a curve from its name: P-256, secp256k1, brainpoolP384r1, sect283k1, Ed25519. None if unknown."""
    c = (curve or "").lower()
    if not c or re.fullmatch(r"[\d.]+", c) or curve in PAIRING_CURVES:
        return None
    if "25519" in c:
        return 255
    if "448" in c:
        return 448
    m = re.search(r"(?<!\d)([1-5]\d\d)(?!\d)", c)
    return int(m.group(1)) if m else None


def _curve(curve: str | None, bits: int | None) -> Transition | None:
    if bits is None:
        return None
    if bits < 224:
        return DISALLOWED
    c = curve or ""
    if bits >= 384 and (re.fullmatch(r"[KB]-\d+", c) or c.lower().startswith("sect")):
        return BINARY_CURVE
    t = SMALL_CURVE if bits < 384 else CLASSICAL
    return t if not c or c in _NIST_CURVES or c.lower() in _NIST_ALIASES else replace(t, named=False)


def for_algorithm(algorithm: str | None, size: int | None = None, curve: str | None = None) -> Transition | None:
    """NIST's dates for a public-key algorithm. None when it is not one, or its curve is not known. RSA and DH of
    unknown size get the dates for 2048 bits and larger."""
    if algorithm == ALG_DSA:
        return DISALLOWED
    if algorithm in (ALG_RSA, ALG_DH):
        return DISALLOWED if size and size < 2048 else CLASSICAL
    if algorithm == ALG_ED25519:
        return SMALL_CURVE
    if algorithm == ALG_ED448:
        return CLASSICAL
    if algorithm == ALG_X25519:
        return replace(SMALL_CURVE, named=False)
    if algorithm == ALG_X448:
        return replace(CLASSICAL, named=False)
    if algorithm == ALG_EC:
        if curve in PAIRING_CURVES:
            return None
        return _curve(curve, curve_bits(curve) if curve else size)
    return None


_SSH_DH_GROUPS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}


def for_key_exchange(name: str | None) -> Transition | None:
    """NIST's dates for a classical TLS group, SSH kex or IKE group. None for hybrids, ML-KEM and unknown names."""
    n = (name or "").lower()
    if not n or "mlkem" in n or "ml-kem" in n or "kyber" in n or "sntrup" in n:
        return None
    if re.fullmatch(r"modp\d+s\d+", n):
        return DISALLOWED  # RFC 5114 groups 22, 23 and 24: FIPS 186-type parameters
    m = re.fullmatch(r"(?:modp|ffdhe)(\d+)", n)
    if m:
        return for_algorithm(ALG_DH, int(m.group(1)))
    m = re.match(r"diffie-hellman-group(\d+)-", n)
    if m:
        return for_algorithm(ALG_DH, _SSH_DH_GROUPS.get(m.group(1)))
    if n.startswith("diffie-hellman-group-exchange"):
        return CLASSICAL
    if "25519" in n:
        return replace(SMALL_CURVE, named=False)
    if "448" in n:
        return replace(CLASSICAL, named=False)
    m = re.search(r"(?:^|[-_])(nistp\d+|p-?\d+|ecp\d+|secp\d+[rk]1|prime\d+v1|brainpoolp\d+\w*)", n)
    if m:
        token = m.group(1)
        bits = curve_bits(token)
        nist = token.startswith(("nistp", "ecp", "p")) and not token.startswith("prime") or token in _NIST_ALIASES
        return _curve(None if nist else token, bits)
    return None


def for_asset(asset: CryptoAsset) -> Transition | None:
    """NIST's dates for a key, certificate, algorithm in code or protocol endpoint."""
    if asset.kind == "protocol":
        return for_key_exchange(asset.key_exchange)
    if (asset.extra or {}).get("composite"):
        return None  # a hybrid: the classical half may stay
    return for_algorithm(asset.algorithm, asset.key_size, asset.curve)


def is_small_curve(asset: CryptoAsset) -> bool:
    t = for_asset(asset)
    return t is not None and t.group == SMALL_CURVE.group


GENERAL = (
    "NIST: curves under 384 bits are deprecated now and disallowed after 2027; RSA, P-384 and larger are "
    "deprecated after 2028 and disallowed after 2032."
)
