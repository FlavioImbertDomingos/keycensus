"""Shared helpers to turn an x509 certificate / public key into a CryptoAsset.

Used by the PEM collector, the TLS collector and Vault PKI.
"""

from __future__ import annotations

import hashlib
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..model import (
    ALG_DH,
    ALG_DSA,
    ALG_EC,
    ALG_ED448,
    ALG_ED25519,
    ALG_RSA,
    ALG_UNKNOWN,
    ALG_X448,
    ALG_X25519,
    KIND_CERTIFICATE,
    STATE_ACTIVE,
    STATE_DEACTIVATED,
    utcnow,
)

_CURVE_NAMES = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp224r1": "P-224",
    "secp192r1": "P-192",
}


def describe_public_key(key: Any) -> tuple[str, int | None, str | None]:
    """(algorithm, key_size, curve) for any cryptography public/private key."""
    if isinstance(key, rsa.RSAPublicKey | rsa.RSAPrivateKey):
        return ALG_RSA, key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey):
        name = key.curve.name
        return ALG_EC, key.curve.key_size, _CURVE_NAMES.get(name, name)
    if isinstance(key, ed25519.Ed25519PublicKey | ed25519.Ed25519PrivateKey):
        return ALG_ED25519, 256, "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey | ed448.Ed448PrivateKey):
        return ALG_ED448, 448, "Ed448"
    if isinstance(key, x25519.X25519PublicKey | x25519.X25519PrivateKey):
        return ALG_X25519, 256, "X25519"
    if isinstance(key, x448.X448PublicKey | x448.X448PrivateKey):
        return ALG_X448, 448, "X448"
    if isinstance(key, dsa.DSAPublicKey | dsa.DSAPrivateKey):
        return ALG_DSA, key.key_size, None
    if isinstance(key, dh.DHPublicKey | dh.DHPrivateKey):
        return ALG_DH, key.key_size, None
    return ALG_UNKNOWN, None, None


def signature_hash_name(cert: x509.Certificate) -> str | None:
    try:
        h = cert.signature_hash_algorithm
    except Exception:  # noqa: BLE001 - e.g. Ed25519 has no separate hash
        return None
    return h.name.upper() if h else None


def spki_sha256(key: Any) -> str | None:
    """SHA-256 of a key's DER SubjectPublicKeyInfo (pass a public or a private key), or None."""
    try:
        pub = key.public_key() if hasattr(key, "public_key") else key
        return hashlib.sha256(pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    except (AttributeError, TypeError, ValueError):
        return None


def _der(data: bytes, at: int = 0) -> tuple[int, int, int]:
    """(tag, start of the content, end) of the DER element at `at`."""
    size, body = data[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        size, body = int.from_bytes(data[body : body + n], "big"), body + n
    if body + size > len(data):
        raise ValueError("DER element runs past its end")
    return data[at], body, body + size


def _der_encode(tag: int, content: bytes) -> bytes:
    n = len(content)
    size = (
        bytes([n]) if n < 0x80 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    )
    return bytes([tag]) + size + content


def _with_extensions(der: bytes, keep: set[int] | None) -> tuple[bytes, int]:
    """The certificate with only the extensions at these positions (all of them for None), and how many it has."""
    _, cert_at, cert_end = _der(der)
    _, tbs_at, tbs_end = _der(der, cert_at)
    at, before = tbs_at, b""
    while at < tbs_end:
        tag, body, end = _der(der, at)
        if tag == 0xA3:  # [3] EXPLICIT Extensions, the last field
            _, ext_at, ext_end = _der(der, body)
            exts = []
            while ext_at < ext_end:
                e = _der(der, ext_at)[2]
                exts.append(der[ext_at:e])
                ext_at = e
            kept = b"".join(x for i, x in enumerate(exts) if keep is None or i in keep)
            tbs = before + (_der_encode(0xA3, _der_encode(0x30, kept)) if kept else b"")
            return _der_encode(0x30, _der_encode(0x30, tbs) + der[tbs_end:cert_end]), len(exts)
        before += der[at:end]
        at = end
    return der, 0


def readable_extensions(cert: x509.Certificate) -> tuple[list[x509.Extension], int]:
    """The certificate's extensions that can be read, and how many cannot. One malformed extension (old public
    roots have a policy notice with characters its string type does not allow) makes `cert.extensions` raise for
    all of them, so then each is read on its own, from a copy of the certificate that has only that one."""
    try:
        return list(cert.extensions), 0
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        pass
    der = cert.public_bytes(Encoding.DER)
    out: list[x509.Extension] = []
    bad = 0
    try:
        count = _with_extensions(der, None)[1]
    except (ValueError, IndexError):
        return [], 1
    for i in range(count):
        try:
            out += list(x509.load_der_x509_certificate(_with_extensions(der, {i})[0]).extensions)
        except (ValueError, IndexError, x509.UnsupportedGeneralNameType):
            bad += 1
    return out, bad


def _key_ids(extensions: dict[type, Any]) -> dict[str, str]:
    """Subject and authority key identifiers (hex), which tie a certificate to the CA certificate that issued it."""
    out: dict[str, str] = {}
    if ski := extensions.get(x509.SubjectKeyIdentifier):
        out["ski"] = ski.digest.hex()
    aki = extensions.get(x509.AuthorityKeyIdentifier)
    if aki and aki.key_identifier:
        out["aki"] = aki.key_identifier.hex()
    return out


def certificate_fields(cert: x509.Certificate) -> dict[str, Any]:
    """Everything CryptoAsset needs from a certificate, as kwargs."""
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):  # an algorithm or curve the library does not know
        key = None
    alg, size, curve = describe_public_key(key)
    found, unreadable = readable_extensions(cert)
    extensions = {type(e.value): e.value for e in found}
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    cn = None
    try:
        cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    except (IndexError, ValueError):
        pass
    san = extensions.get(x509.SubjectAlternativeName)
    sans = [str(n.value) for n in san] if san else []
    constraints = extensions.get(x509.BasicConstraints)
    is_ca = bool(constraints and constraints.ca)
    key_usage: list[str] = []
    ku = extensions.get(x509.KeyUsage)
    for attr, label in (
        ("digital_signature", "sign"),
        ("key_encipherment", "encrypt"),
        ("key_cert_sign", "sign"),
        ("crl_sign", "sign"),
        ("key_agreement", "derive"),
    ):
        if getattr(ku, attr, False) and label not in key_usage:
            key_usage.append(label)
    not_after = cert.not_valid_after_utc
    return {
        "kind": KIND_CERTIFICATE,
        "name": cn or subject or "certificate",
        "algorithm": alg,
        "key_size": size,
        "curve": curve,
        "key_type": "public-key",
        "purposes": key_usage or ["verify"],
        "created": cert.not_valid_before_utc,
        "expires": not_after,
        "state": STATE_ACTIVE if not_after > utcnow() else STATE_DEACTIVATED,
        "subject": subject,
        "issuer": issuer,
        "signature_algorithm": _sig_alg_name(cert),
        "signature_hash": signature_hash_name(cert),
        "self_signed": subject == issuer,
        "fingerprint_sha256": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
        "public_key_sha256": spki_sha256(key) if key is not None else None,
        "extra": {
            "serial": format(cert.serial_number, "x"),
            "sans": sans,
            "is_ca": is_ca,
            **_key_ids(extensions),
            **({"unreadable_extensions": unreadable} if unreadable else {}),
            **({"serial_not_positive": True} if cert.serial_number <= 0 else {}),
        },
    }


def _sig_alg_name(cert: x509.Certificate) -> str:
    try:
        return cert.signature_algorithm_oid._name  # noqa: SLF001 - friendly name is only here
    except AttributeError:
        return cert.signature_algorithm_oid.dotted_string
