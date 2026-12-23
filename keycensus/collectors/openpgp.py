"""The algorithm, size and curve of an OpenPGP public key (RFC 9580), for GPG signing keys on GitHub and GitLab.

Only the primary key packet is read: its version, creation time and public key algorithm, the modulus size of an
RSA or DSA key, and the curve OID of an ECDSA, EdDSA or ECDH key. The post-quantum composite algorithms of
draft-ietf-openpgp-pqc are recognised by their code points. Nothing is verified: the key is described, not
trusted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime

# public key algorithm -> (keycensus algorithm, fixed curve or None, fixed size or None, composite classical half)
ALGORITHMS = {
    1: ("RSA", None, None, None), 2: ("RSA", None, None, None), 3: ("RSA", None, None, None),
    16: ("DH", None, None, None), 17: ("DSA", None, None, None),
    18: ("EC", None, None, None), 19: ("EC", None, None, None), 22: ("Ed25519", "Ed25519", 256, None),
    25: ("X25519", "X25519", 256, None), 26: ("X448", "X448", 448, None),
    27: ("Ed25519", "Ed25519", 256, None), 28: ("Ed448", "Ed448", 456, None),
    30: ("ML-DSA", None, 65, "Ed25519"), 31: ("ML-DSA", None, 87, "Ed448"),
    32: ("SLH-DSA", None, 128, None), 33: ("SLH-DSA", None, 128, None), 34: ("SLH-DSA", None, 256, None),
    35: ("ML-KEM", None, 768, "X25519"), 36: ("ML-KEM", None, 1024, "X448"),
}  # fmt: skip
CURVES = {
    "2a8648ce3d030107": ("P-256", 256), "2b81040022": ("P-384", 384), "2b81040023": ("P-521", 521),
    "2b06010401da470f01": ("Ed25519", 256), "2b060104019755010501": ("X25519", 256),
    "2b2403030208010107": ("brainpoolP256r1", 256), "2b240303020801010b": ("brainpoolP384r1", 384),
    "2b240303020801010d": ("brainpoolP512r1", 512),
}  # fmt: skip


class OpenPgpError(ValueError):
    pass


@dataclass
class PgpKey:
    version: int
    algorithm_id: int
    algorithm: str
    key_size: int | None
    curve: str | None
    created: datetime | None
    fingerprint: str
    extra: dict = field(default_factory=dict)


def dearmor(text: str) -> bytes:
    """The binary packets of an ASCII-armored key, or the base64 GitHub returns as `public_key`."""
    text = text.strip()
    if "-----BEGIN" in text:
        body = text.split("-----BEGIN", 1)[1].split("\n", 1)[1]
        body = body.split("-----END", 1)[0]
        lines = [ln.strip() for ln in body.splitlines()]
        if "" in lines:  # armor headers end at the first blank line
            lines = lines[lines.index("") + 1 :]
        lines = [ln for ln in lines if ln and not ln.startswith("=")]
        text = "".join(lines)
    try:
        return base64.b64decode(re.sub(r"\s+", "", text), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise OpenPgpError(f"not base64: {exc}") from exc


def _first_packet(data: bytes) -> tuple[int, bytes]:
    if not data or not data[0] & 0x80:
        raise OpenPgpError("not an OpenPGP packet")
    b = data[0]
    if b & 0x40:  # new format
        tag, i = b & 0x3F, 1
        first = data[i]
        if first < 192:
            length, i = first, i + 1
        elif first < 224:
            length, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
        elif first == 255:
            length, i = struct.unpack(">I", data[i + 1 : i + 5])[0], i + 5
        else:
            raise OpenPgpError("partial body lengths are not used for keys")
    else:
        tag, ltype, i = (b >> 2) & 0x0F, b & 0x03, 1
        if ltype == 3:
            raise OpenPgpError("indeterminate length")
        n = (1, 2, 4)[ltype]
        length, i = int.from_bytes(data[i : i + n], "big"), i + n
    body = data[i : i + length]
    if len(body) != length:
        raise OpenPgpError("packet ends early")
    return tag, body


def _mpi_bits(body: bytes, at: int) -> int:
    return struct.unpack(">H", body[at : at + 2])[0]


def parse(text: str) -> PgpKey:
    data = dearmor(text)
    tag, body = _first_packet(data)
    if tag not in (6, 14):
        raise OpenPgpError(f"first packet is tag {tag}, not a public key")
    version = body[0]
    if version not in (4, 5, 6):
        raise OpenPgpError(f"key version {version} is not supported")
    created = datetime.fromtimestamp(struct.unpack(">I", body[1:5])[0], UTC)
    at = 5 + (4 if version in (5, 6) else 0) + 1
    alg_id = body[at - 1]
    if alg_id not in ALGORITHMS:
        raise OpenPgpError(f"unknown public key algorithm {alg_id}")
    alg, curve, size, composite = ALGORITHMS[alg_id]
    if alg in ("RSA", "DSA", "DH"):
        size = _mpi_bits(body, at)
    elif alg_id in (18, 19, 22):
        n = body[at]
        oid = body[at + 1 : at + 1 + n].hex()
        curve, size = CURVES.get(oid, (f"oid:{oid}", None))
        if alg_id == 22 or curve == "Ed25519":
            alg = "Ed25519"
        elif curve == "X25519":
            alg = "X25519"
    if version == 4:
        fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).hexdigest()  # noqa: S324 - the v4 fingerprint
    else:
        fp = hashlib.sha256(bytes([0x9B if version == 6 else 0x9A]) + struct.pack(">I", len(body)) + body).hexdigest()
    extra = {"pgp_version": version, "pgp_algorithm_id": alg_id}
    if composite:
        extra["composite"] = composite
    return PgpKey(version, alg_id, alg, size, curve, created, fp.upper(), extra)
