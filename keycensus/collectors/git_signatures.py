"""How commits and tags are signed: OpenPGP, SSH (SSHSIG) or X.509 (CMS), and with which key.

git stores a signature as an ASCII-armored block, in a commit's `gpgsig` header or at the end of an
annotated tag's message. Each format names the signer's key well enough for an inventory:

* OpenPGP (RFC 9580): the signature packet gives the public key algorithm, the hash and the issuer
  fingerprint. An RSA key's size is read from the signature value, which is as long as the modulus
  (rounded up to the usual key sizes), and an ECDSA curve from the length of r.
* SSH (OpenSSH PROTOCOL.sshsig): the signature carries the whole public key, so type, size and
  fingerprint are exact, as are hybrid ML-DSA keys.
* X.509 (CMS SignedData, used by gitsign and smimesign): the signer's certificate is in the
  signature, so the algorithm, size, subject and issuer come from it (gitsign's are short-lived
  Sigstore certificates).

Nothing is verified: no keyring, allowed-signers file or trust store is consulted. The question is
which algorithms the history depends on, not whether each signature is valid.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from .openpgp import ALGORITHMS, OpenPgpError, dearmor
from .x509util import describe_public_key

PGP_HASHES = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512", 11: "SHA-224",
              12: "SHA3-256", 14: "SHA3-512"}  # fmt: skip
WEAK_HASHES = {"MD5", "SHA-1", "RIPEMD-160"}
_BLOCK = re.compile(r"-----BEGIN (PGP SIGNATURE|SSH SIGNATURE|SIGNED MESSAGE)-----.*?-----END \1-----", re.DOTALL)


class SignatureError(ValueError):
    pass


@dataclass
class Signature:
    kind: str  # gpg | ssh | x509
    algorithm: str
    key_size: int | None = None
    curve: str | None = None
    hash: str | None = None
    key_id: str | None = None  # OpenPGP issuer fingerprint or key id, SSH fingerprint, certificate SHA-256
    extra: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        """A short name for counting: RSA-4096, Ed25519, ECDSA P-256, ML-DSA-65."""
        if self.algorithm == "EC":
            return f"ECDSA {self.curve or ''}".strip()
        if self.algorithm in ("RSA", "DSA") and self.key_size:
            return f"{self.algorithm}-{self.key_size}"
        if self.algorithm in ("ML-DSA", "SLH-DSA") and self.key_size:
            return f"{self.algorithm}-{self.key_size}"
        return self.algorithm


def find_block(text: str) -> str | None:
    """The signature block at the end of a tag message, if there is one."""
    m = _BLOCK.search(text)
    return m.group(0) if m else None


def parse(block: str) -> Signature:
    if "BEGIN PGP SIGNATURE" in block:
        return _pgp(block)
    if "BEGIN SSH SIGNATURE" in block:
        return _ssh(block)
    if "BEGIN SIGNED MESSAGE" in block:
        return _x509(block)
    raise SignatureError("not a signature git writes")


# ---------------------------------------------------------------- OpenPGP


def _packets(data: bytes):
    i = 0
    while i < len(data):
        b = data[i]
        if not b & 0x80:
            raise SignatureError("not an OpenPGP packet")
        if b & 0x40:
            tag, i = b & 0x3F, i + 1
            first = data[i]
            if first < 192:
                length, i = first, i + 1
            elif first < 224:
                length, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
            elif first == 255:
                length, i = struct.unpack(">I", data[i + 1 : i + 5])[0], i + 5
            else:
                raise SignatureError("partial body length")
        else:
            tag, ltype, i = (b >> 2) & 0x0F, b & 0x03, i + 1
            if ltype == 3:
                length = len(data) - i
            else:
                n = (1, 2, 4)[ltype]
                length, i = int.from_bytes(data[i : i + n], "big"), i + n
        yield tag, data[i : i + length]
        i += length


def _subpackets(data: bytes):
    i = 0
    while i < len(data):
        first = data[i]
        if first < 192:
            length, i = first, i + 1
        elif first < 255:
            length, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
        else:
            length, i = struct.unpack(">I", data[i + 1 : i + 5])[0], i + 5
        if length == 0 or i + length > len(data):
            return
        yield data[i] & 0x7F, data[i + 1 : i + length]
        i += length


def _rsa_size(bits: int) -> int:
    """The modulus size an RSA signature of `bits` bits implies (a signature can have a few leading zero bits)."""
    for size in (1024, 1536, 2048, 3072, 4096, 6144, 8192, 16384):
        if bits <= size:
            return size
    return bits


def _ec_curve(bits: int) -> tuple[str, int]:
    if bits <= 256:
        return "P-256", 256
    if bits <= 384:
        return "P-384", 384
    return "P-521", 521


def _pgp(block: str) -> Signature:
    try:
        data = dearmor(block)
        body = next(b for tag, b in _packets(data) if tag == 2)
    except (OpenPgpError, StopIteration, IndexError) as exc:
        raise SignatureError(f"no OpenPGP signature packet: {exc}") from exc
    version = body[0]
    if version not in (4, 6):
        raise SignatureError(f"signature version {version} is not supported")
    alg_id, hash_id = body[2], body[3]
    if alg_id not in ALGORITHMS:
        raise SignatureError(f"unknown public key algorithm {alg_id}")
    n = 4 if version == 6 else 2
    at = 4
    hashed_len = int.from_bytes(body[at : at + n], "big")
    hashed = body[at + n : at + n + hashed_len]
    at += n + hashed_len
    unhashed_len = int.from_bytes(body[at : at + n], "big")
    unhashed = body[at + n : at + n + unhashed_len]
    at += n + unhashed_len + 2  # hash prefix
    key_id = None
    for typ, sub in list(_subpackets(hashed)) + list(_subpackets(unhashed)):
        if typ == 33 and len(sub) > 1:  # issuer fingerprint
            key_id = sub[1:].hex().upper()
        elif typ == 16 and key_id is None:  # issuer key id
            key_id = sub.hex().upper()
    alg, curve, size, composite = ALGORITHMS[alg_id]
    extra = {"pgp_version": version, "pgp_algorithm_id": alg_id}
    if composite:
        extra["composite"] = composite
    if version == 4 and alg_id in (1, 3, 17, 19) and at + 2 <= len(body):
        bits = struct.unpack(">H", body[at : at + 2])[0]
        if alg == "RSA":
            size = _rsa_size(bits)
            extra["key_size_from_signature"] = True
        elif alg == "DSA":
            extra["dsa_q_bits"] = bits
        elif alg_id == 19:
            curve, size = _ec_curve(bits)
            extra["curve_from_signature"] = True
    elif alg_id == 22:
        alg, curve, size = "Ed25519", "Ed25519", 256
    return Signature("gpg", alg, size, curve, PGP_HASHES.get(hash_id, f"hash {hash_id}"), key_id, extra)


# ---------------------------------------------------------------- SSH


def _ssh_string(data: bytes, at: int) -> tuple[bytes, int]:
    n = struct.unpack(">I", data[at : at + 4])[0]
    return data[at + 4 : at + 4 + n], at + 4 + n


def _ssh(block: str) -> Signature:
    from .keyfiles import KeyfileError, _ssh_key_fields  # noqa: PLC0415 - keyfiles is large; load on use

    body = "".join(ln.strip() for ln in block.splitlines() if ln and not ln.startswith("-----"))
    try:
        data = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignatureError(f"not base64: {exc}") from exc
    if data[:6] != b"SSHSIG":
        raise SignatureError("not an SSHSIG signature")
    try:
        at = 10  # magic and uint32 version
        blob, at = _ssh_string(data, at)
        namespace, at = _ssh_string(data, at)
        _reserved, at = _ssh_string(data, at)
        hash_alg, at = _ssh_string(data, at)
        f = _ssh_key_fields(blob, "public-key", "ssh signing key")
    except (struct.error, KeyfileError, ValueError) as exc:
        raise SignatureError(f"SSHSIG: {exc}") from exc
    ex = f["extra"]
    extra = {"ssh_key_type": ex.get("ssh_key_type"), "namespace": namespace.decode("utf-8", "replace")}
    if ex.get("composite"):
        extra["composite"] = ex["composite"]
    return Signature("ssh", f.get("algorithm") or "unknown", f.get("key_size"), f.get("curve"),
                     hash_alg.decode().upper().replace("SHA", "SHA-"), ex.get("ssh_fingerprint"), extra)  # fmt: skip


# ---------------------------------------------------------------- X.509 (CMS)


def _leaf(certs: list[x509.Certificate]) -> x509.Certificate:
    """The signer's certificate: the first one that is not a CA (gitsign adds the Fulcio chain after it)."""
    for c in certs:
        try:
            if not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                return c
        except x509.ExtensionNotFound:
            return c
    return certs[0]


def _x509(block: str) -> Signature:
    body = "".join(ln.strip() for ln in block.splitlines() if ln and not ln.startswith("-----"))
    try:
        certs = pkcs7.load_der_pkcs7_certificates(base64.b64decode(body, validate=True))
    except (binascii.Error, ValueError) as exc:
        raise SignatureError(f"CMS: {exc}") from exc
    if not certs:
        raise SignatureError("the CMS signature carries no certificate")
    cert = _leaf(certs)
    alg, size, curve = describe_public_key(cert.public_key())
    der_fp = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    issuer = cert.issuer.rfc4514_string()
    extra = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": issuer,
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sigstore": "sigstore" in issuer.lower(),
    }
    return Signature("x509", alg, size, curve, cert.signature_hash_algorithm.name.upper().replace("SHA", "SHA-")
                     if cert.signature_hash_algorithm else None, der_fp.upper(), extra)  # fmt: skip
