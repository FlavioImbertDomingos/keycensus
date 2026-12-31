"""How strong is this algorithm, classically and against a quantum computer?

Two questions every inventory has to answer per asset:

1. **Classical security level** (bits) -- what everyone has cared about since
   the 90s. RSA-2048 ≈ 112 bits, P-256 = 128 bits, AES-256 = 256 bits.
   Sources: NIST SP 800-57 Part 1 Rev. 5, Table 2.

2. **Quantum readiness** -- quantum-vulnerable public-key algorithms (RSA, ECDSA,
   ECDH, DH, DSA, EdDSA) are all broken by Shor's algorithm. NIST's dates for them
   depend on the algorithm and curve since 30 December 2026; they are in
   transitions.py. NIST does not expect to move off AES-128/192/256 or SHA-2, because Grover's algorithm
   costs them far less than Shor's costs RSA and ECC. keycensus still marks
   AES-128/192 "quantum-reduced" as a margin note, not as a NIST requirement.
   3DES, DES, RC4 and the old 64-bit block ciphers are "classically-weak": they fail
   today, for reasons that have nothing to do with Shor, so they are not part of the
   post-quantum migration count.

`nist_quantum_level` follows the NIST PQC evaluation levels used by CycloneDX:
1 = at least as hard as AES-128 key search, 2 = SHA-256 collision,
3 = AES-192, 4 = SHA-384 collision, 5 = AES-256. 0 = broken by Shor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..model import (
    ALG_3DES,
    ALG_AES,
    ALG_CHACHA20,
    ALG_DES,
    ALG_DH,
    ALG_DSA,
    ALG_EC,
    ALG_ED448,
    ALG_ED25519,
    ALG_HMAC,
    ALG_ML_DSA,
    ALG_ML_KEM,
    ALG_RC4,
    ALG_RSA,
    ALG_SLH_DSA,
    ALG_X448,
    ALG_X25519,
    CryptoAsset,
)
from . import transitions

QUANTUM_VULNERABLE = "quantum-vulnerable"  # broken by Shor's algorithm
QUANTUM_REDUCED = "quantum-reduced"  # Grover halves the strength; may still be OK
QUANTUM_SAFE = "quantum-safe"  # PQC algorithm or symmetric ≥ 256-bit
QUANTUM_HYBRID = "hybrid"  # classical + post-quantum key exchange: allowed by NIST IR 8547, but temporary
CLASSICALLY_WEAK = "classically-weak"  # 3DES, DES, RC4 ...: replace now; no quantum computer needed
QUANTUM_UNKNOWN = "unknown"

LEGACY_CIPHERS = {"Blowfish", "RC2", "IDEA", "CAST5"}
BROKEN_HASHES = {"MD2", "MD4", "MD5", "SHA-1"}
HASHES = BROKEN_HASHES | {"SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"}
_HASH = re.compile(r"(SHA|SHA3)-(\d{3}(?:/\d{3})?)")

PUBLIC_KEY_CLASSICAL = {ALG_RSA, ALG_EC, ALG_DSA, ALG_DH, ALG_ED25519, ALG_ED448, ALG_X25519, ALG_X448}
PQC = {ALG_ML_KEM, ALG_ML_DSA, ALG_SLH_DSA}
SYMMETRIC = {ALG_AES, ALG_3DES, ALG_DES, ALG_RC4, ALG_CHACHA20, ALG_HMAC}

# NIST SP 800-57 Pt.1 Rev.5 Table 2: security strength of asymmetric key sizes.
_RSA_DH_DSA_STRENGTH = [(1024, 80), (2048, 112), (3072, 128), (7680, 192), (15360, 256)]
_EC_STRENGTH = [(160, 80), (224, 112), (256, 128), (384, 192), (512, 256)]

CURVE_BITS = {
    "P-256": 256, "secp256r1": 256, "prime256v1": 256,
    "P-384": 384, "secp384r1": 384,
    "P-521": 521, "secp521r1": 521,
    "P-224": 224, "secp224r1": 224,
    "P-192": 192, "secp192r1": 192,
    "secp256k1": 256,
    "brainpoolP256r1": 256, "brainpoolP384r1": 384, "brainpoolP512r1": 512,
    "BLS12-381": 255, "BLS12-377": 253, "BN254": 254,
    "Ed25519": 256, "X25519": 256, "Ed448": 448, "X448": 448,
}  # fmt: skip


def _table_lookup(bits: int, table: list[tuple[int, int]]) -> int:
    strength = 0
    for size, s in table:
        if bits >= size:
            strength = s
    return strength


@dataclass
class Strength:
    classical_bits: int | None
    quantum_class: str
    nist_quantum_level: int | None
    note: str


# Key exchange used by protocol endpoints. TLS names come from the IANA supported-groups registry,
# SSH names from the kex algorithm lists (RFC 9142, draft-ietf-sshm-mlkem-hybrid-kex).
_KEX_HYBRID = {
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
    "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
}  # fmt: skip
# Hybrids whose post-quantum half is not a NIST standard: pre-FIPS 203 Kyber, and Streamlined NTRU Prime.
_KEX_HYBRID_NONSTANDARD = {
    "x25519kyber768draft00", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
}  # fmt: skip
_KEX_PQC = {"mlkem512", "mlkem768", "mlkem1024"}


def key_exchange_class(name: str | None) -> tuple[str, str]:
    """(quantum class, note) for a TLS group or SSH kex algorithm name."""
    if not name:
        return QUANTUM_UNKNOWN, "Key exchange not probed."
    n = name.lower()
    if "+" in n:  # IKEv2 (RFC 9370): an (EC)DH group plus additional key exchanges, e.g. curve25519+ml-kem-768
        group, *more = n.split("+")
        if any(m.replace("-", "") in _KEX_PQC for m in more):
            return QUANTUM_HYBRID, (
                f"{name}: IKEv2 key exchange with ML-KEM as an additional key exchange (RFC 9370), so the IKE SA "
                f"is a hybrid of {group} and ML-KEM. NIST IR 8547 allows hybrids but calls them temporary."
            )  # fmt: skip
        n = group
    if n.replace("-", "") in _KEX_PQC:
        return QUANTUM_SAFE, f"{name}: pure ML-KEM (FIPS 203) key exchange."
    if n in _KEX_HYBRID:
        return QUANTUM_HYBRID, (
            f"{name}: hybrid of a classical and an ML-KEM key exchange. NIST IR 8547 allows hybrids but calls them "
            "temporary and expects a second transition to ML-KEM only."
        )
    if n in _KEX_HYBRID_NONSTANDARD:
        return QUANTUM_HYBRID, (
            f"{name}: hybrid whose post-quantum half is not a NIST standard (pre-FIPS 203 Kyber or NTRU Prime). "
            "Protects against harvest-now-decrypt-later, but move to an ML-KEM hybrid."
        )
    return QUANTUM_VULNERABLE, (
        f"{name}: classical key exchange, broken by Shor's algorithm. Traffic recorded today can be decrypted later. "
        f"{_dates(transitions.for_key_exchange(name))}"
    )


def _dates(t: transitions.Transition | None) -> str:
    return t.note if t else transitions.GENERAL


def assess(asset: CryptoAsset) -> Strength:
    if asset.kind == "protocol":
        q, note = key_exchange_class(asset.key_exchange)
        return Strength(None, q, None, note)
    alg = asset.algorithm
    size = asset.key_size
    if asset.curve and not size:
        size = CURVE_BITS.get(asset.curve)

    if alg in (ALG_RSA, ALG_DSA, ALG_DH):
        bits = _table_lookup(size or 0, _RSA_DH_DSA_STRENGTH) if size else None
        return Strength(
            bits,
            QUANTUM_VULNERABLE,
            0,
            f"Broken by Shor's algorithm; migrate to ML-KEM / ML-DSA. {_dates(transitions.for_asset(asset))}",
        )
    if alg == ALG_EC and asset.curve in transitions.PAIRING_CURVES:
        return Strength(
            _table_lookup(size or 0, _EC_STRENGTH) or None,
            QUANTUM_VULNERABLE,
            0,
            f"{asset.curve} is a pairing-friendly curve. U.S. agencies said on 30 December 2026 that pairing-based "
            "cryptography is among the most vulnerable and should be mitigated immediately.",
        )
    if alg in (ALG_EC, ALG_ED25519, ALG_ED448, ALG_X25519, ALG_X448):
        bits = _table_lookup(size or 0, _EC_STRENGTH) if size else None
        return Strength(
            bits,
            QUANTUM_VULNERABLE,
            0,
            "Elliptic-curve: broken by Shor's algorithm; migrate to ML-KEM / ML-DSA. "
            f"{_dates(transitions.for_asset(asset))}",
        )
    if alg in PQC and (asset.extra or {}).get("composite"):
        level = {44: 2, 65: 3, 87: 5}.get(size or 0)
        classical = asset.extra["composite"]
        return Strength(None, QUANTUM_HYBRID, level,
                        f"Hybrid signature key: {alg}-{size} and {classical} in one composite key; a signature needs "
                        f"both, so it holds while either does. NIST IR 8547 allows hybrids but expects a later move "
                        f"to {alg} alone.")  # fmt: skip
    if alg in PQC:
        level = {512: 1, 768: 3, 1024: 5, 44: 2, 65: 3, 87: 5}.get(size or 0)
        note = "NIST FIPS 203/204/205 post-quantum algorithm."
        if alg == ALG_ML_KEM and size == 512:
            note += " NIST IR 8547 recommends ML-KEM-768 as the default; 512 is for constrained cases."
        return Strength(None, QUANTUM_SAFE, level, note)
    if alg == ALG_AES:
        if size == 256:
            return Strength(
                256,
                QUANTUM_SAFE,
                5,
                "AES-256: Grover reduces to ~128-bit effective; considered quantum-safe.",
            )
        if size == 192:
            return Strength(192, QUANTUM_REDUCED, 3, "AES-192: NIST keeps it (category 3); AES-256 adds margin.")
        if size == 128:
            return Strength(
                128,
                QUANTUM_REDUCED,
                1,
                "AES-128: NIST IR 8547 keeps it (category 1); AES-256 adds margin for data that must "
                "stay secret for decades.",
            )
        return Strength(size, QUANTUM_UNKNOWN, None, "AES with unusual key size.")
    if alg == ALG_CHACHA20:
        return Strength(256, QUANTUM_SAFE, 5, "ChaCha20 256-bit key; quantum-safe.")
    if alg == ALG_HMAC:
        if size and size >= 256:
            return Strength(
                size,
                QUANTUM_SAFE,
                5 if size >= 384 else 2,
                "HMAC with ≥256-bit key/hash; quantum-safe.",
            )
        return Strength(size, QUANTUM_REDUCED, 1, "HMAC with short key/hash.")
    if alg == ALG_3DES:
        return Strength(
            112 if (size or 192) >= 168 else 80,
            CLASSICALLY_WEAK,
            0,
            "Triple-DES is disallowed by NIST SP 800-131A Rev.2 after 2023 and 'weak' under PCI DSS v4.",
        )
    if alg in (ALG_DES, ALG_RC4):
        return Strength(
            56 if alg == ALG_DES else 0,
            CLASSICALLY_WEAK,
            0,
            f"{alg} is broken classically; retire immediately.",
        )
    if alg in LEGACY_CIPHERS:
        return Strength(None, CLASSICALLY_WEAK, 0,
                        f"{alg} has a 64-bit block (SWEET32) or known weaknesses; replace with AES-GCM.")  # fmt: skip
    if alg in BROKEN_HASHES:
        return Strength(0, QUANTUM_UNKNOWN, None,
                        f"{alg} collisions are practical; never use it for signatures, certificates "
                        "or integrity.")  # fmt: skip
    m = _HASH.fullmatch(alg)
    if m:
        bits = int(m.group(2).split("/")[-1])
        level = {224: 1, 256: 2, 384: 4, 512: 5}.get(bits)
        return Strength(bits // 2, QUANTUM_SAFE, level, f"{alg}: NIST does not plan to move off SHA-2 or SHA-3.")
    return Strength(None, QUANTUM_UNKNOWN, None, "Algorithm not recognised.")


# PCI DSS v4.0 glossary, "Strong Cryptography": AES ≥128, TDEA ≥112 (three-key, legacy),
# RSA ≥2048, ECC ≥224, DSA/DH ≥2048/224. Below these = weak.
def is_weak_key_size(asset: CryptoAsset) -> bool:
    alg, size = asset.algorithm, asset.key_size
    if asset.curve and not size:
        size = CURVE_BITS.get(asset.curve)
    if size is None:
        return False
    if alg in (ALG_RSA, ALG_DSA, ALG_DH):
        return size < 2048
    if alg == ALG_EC:
        return size < 224
    if alg == ALG_AES:
        return size < 128
    if alg == ALG_HMAC:
        return size < 128
    return False


def primitive_for(asset: CryptoAsset) -> str:
    """CycloneDX algorithmProperties.primitive."""
    alg = asset.algorithm
    if alg in (ALG_AES, ALG_3DES, ALG_DES):
        return "block-cipher"
    if alg in (ALG_RC4, ALG_CHACHA20):
        return "stream-cipher"
    if alg == ALG_HMAC:
        return "mac"
    if alg in (ALG_RSA,):
        return "pke" if "encrypt" in asset.purposes and "sign" not in asset.purposes else "signature"
    if alg in (ALG_ED25519, ALG_ED448, ALG_DSA, ALG_ML_DSA, ALG_SLH_DSA):
        return "signature"
    if alg == ALG_EC:
        return "signature" if "derive" not in asset.purposes else "key-agree"
    if alg in (ALG_X25519, ALG_X448, ALG_DH):
        return "key-agree"
    if alg == ALG_ML_KEM:
        return "kem"
    if alg in BROKEN_HASHES or _HASH.fullmatch(alg or ""):
        return "hash"
    if alg in LEGACY_CIPHERS or alg in ("Camellia", "SEED", "SM4"):
        return "block-cipher"
    return "unknown"
