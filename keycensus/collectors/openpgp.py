"""The algorithm, size and curve of an OpenPGP key (RFC 9580): GPG keys on GitHub and GitLab, and key files on disk.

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
from datetime import UTC, datetime, timedelta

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


# ====================================================================== keyrings and key files on disk
# What `gpg --export`, `--export-secret-keys`, pubring.gpg, secring.gpg and pubring.kbx hold: transferable
# keys (RFC 9580 section 10.1), each a primary key, user IDs, subkeys and the signatures binding them. From
# the signatures only what describes the key is read: its usage flags, its expiry and whether it is revoked.

FLAGS = {0x01: "C", 0x02: "S", 0x04: "E", 0x08: "E", 0x20: "A"}  # certify, sign, encrypt, authenticate
_FIXED = {25: 32, 26: 56, 27: 32, 28: 57}  # X25519, X448, Ed25519, Ed448 public key octets


@dataclass
class RingKey:
    key: PgpKey
    secret: bool
    protected: bool | None  # secret keys: True with a passphrase (S2K), False in the clear, None unknown
    subkey: bool
    primary_fingerprint: str
    user_ids: list[str] = field(default_factory=list)
    flags: str = ""
    expires: datetime | None = None
    revoked: bool = False


def packets(data: bytes):
    """(tag, body) for each packet; stops at anything it cannot frame."""
    i = 0
    while i < len(data):
        try:
            tag, body = _first_packet(data[i:])
        except (OpenPgpError, IndexError, struct.error):
            return
        b = data[i]
        if b & 0x40:
            first = data[i + 1]
            head = 2 if first < 192 else 3 if first < 224 else 6
        else:
            head = 1 + (1, 2, 4)[b & 0x03]
        yield tag, body
        i += head + len(body)


def _mpi_end(body: bytes, at: int) -> int:
    return at + 2 + (_mpi_bits(body, at) + 7) // 8


def _public_end(body: bytes) -> int | None:
    """Where the public key material of a key packet ends (a secret key packet continues after it)."""
    version, alg = body[0], body[5]
    if version in (5, 6):
        return 10 + struct.unpack(">I", body[6:10])[0]
    at = 6
    if alg in (1, 2, 3):
        return _mpi_end(body, _mpi_end(body, at))
    if alg == 16:
        for _ in range(3):
            at = _mpi_end(body, at)
        return at
    if alg == 17:
        for _ in range(4):
            at = _mpi_end(body, at)
        return at
    if alg in (18, 19, 22):
        at = _mpi_end(body, at + 1 + body[at])
        return at + 1 + body[at] if alg == 18 else at  # ECDH: KDF parameters
    if alg in _FIXED:
        return at + _FIXED[alg]
    return None


def _key_packet(body: bytes, secret: bool) -> tuple[PgpKey, bool | None]:
    end = _public_end(body) if secret else len(body)
    public = body[:end] if end else body
    k = parse_packet(public)
    protected = None
    if secret and end is not None and end < len(body):
        protected = body[end] != 0  # S2K usage octet: 0 means the secret key material is not encrypted
    return k, protected


def parse_packet(body: bytes) -> PgpKey:
    """A PgpKey from a public key or subkey packet body."""
    hdr = bytes([0xC6]) + (bytes([len(body)]) if len(body) < 192 else b"\xff" + struct.pack(">I", len(body)))
    return parse(base64.b64encode(hdr + body).decode())


def _signature_info(body: bytes) -> tuple[int, str, int | None, str | None]:
    """(signature type, key flags, key expiry in seconds after creation, issuer) of a v4 or v6 signature."""
    version, sigtype = body[0], body[1]
    n = 4 if version == 6 else 2
    hashed_len = int.from_bytes(body[4 : 4 + n], "big")
    hashed = body[4 + n : 4 + n + hashed_len]
    at = 4 + n + hashed_len
    unhashed = body[at + n : at + n + int.from_bytes(body[at : at + n], "big")]
    flags, expiry, issuer = "", None, None
    for area in (hashed, unhashed):
        i = 0
        while i < len(area):
            first = area[i]
            if first < 192:
                ln, i = first, i + 1
            elif first < 255:
                ln, i = ((first - 192) << 8) + area[i + 1] + 192, i + 2
            else:
                ln, i = struct.unpack(">I", area[i + 1 : i + 5])[0], i + 5
            if ln == 0:
                break
            typ, val = area[i] & 0x7F, area[i + 1 : i + ln]
            if area is hashed and typ == 27 and val:
                flags = "".join(sorted({c for bit, c in FLAGS.items() if val[0] & bit}, key="CSEA".index))
            elif area is hashed and typ == 9 and len(val) == 4:
                expiry = struct.unpack(">I", val)[0] or None
            elif typ == 33 and len(val) > 1:
                issuer = val[1:].hex().upper()
            elif typ == 16 and issuer is None:
                issuer = val.hex().upper()
            i += ln
    return sigtype, flags, expiry, issuer


def _keybox(data: bytes) -> list[bytes]:
    """The OpenPGP keyblocks inside a GnuPG keybox (pubring.kbx)."""
    out, i = [], 0
    while i + 12 <= len(data):
        length, btype = struct.unpack(">I", data[i : i + 4])[0], data[i + 4]
        if length < 12 or i + length > len(data):
            break
        if btype == 2:  # an OpenPGP blob
            off, ln = struct.unpack(">II", data[i + 8 : i + 16])
            out.append(data[i + off : i + off + ln])
        i += length
    return out


def looks_like_keyring(data: bytes) -> bool:
    head = data[:4096]
    if b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in head or b"-----BEGIN PGP PRIVATE KEY BLOCK-----" in head:
        return True
    if data[8:12] == b"KBXf":
        return True
    try:
        tag, _ = _first_packet(data[:65536])
    except (OpenPgpError, IndexError, struct.error):
        return False
    return tag in (5, 6)


def read_keyring(data: bytes) -> list[RingKey]:
    """Every primary key and subkey in an armored or binary key file, a keyring or a keybox."""
    if data[8:12] == b"KBXf":
        blocks = _keybox(data)
    elif b"-----BEGIN PGP" in data[:4096]:
        text = data.decode("utf-8", "replace")
        blocks = [dearmor(m.group(0)) for m in re.finditer(
            r"-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----.*?-----END PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----",
            text, re.DOTALL)]  # fmt: skip
    else:
        blocks = [data]
    out: list[RingKey] = []
    for block in blocks:
        primary: RingKey | None = None
        current: RingKey | None = None
        for tag, body in packets(block):
            if tag in (5, 6, 7, 14):
                try:
                    k, protected = _key_packet(body, secret=tag in (5, 7))
                except (OpenPgpError, IndexError, struct.error):
                    current = None
                    continue
                sub = tag in (7, 14)
                if not sub:
                    primary = None
                owner = primary.key.fingerprint if sub and primary else k.fingerprint
                rk = RingKey(k, tag in (5, 7), protected, sub, owner)
                if not sub:
                    primary = rk
                current = rk
                out.append(rk)
            elif tag == 13 and primary is not None:
                primary.user_ids.append(body.decode("utf-8", "replace"))
            elif tag == 2 and current is not None and primary is not None and len(body) > 6:
                try:
                    sigtype, flags, expiry, issuer = _signature_info(body)
                except (IndexError, struct.error):
                    continue
                if issuer and not primary.key.fingerprint.endswith(issuer):
                    continue  # a certification by someone else
                target = current if current.subkey and sigtype in (0x18, 0x28) else primary
                if sigtype in (0x20, 0x28):
                    target.revoked = True
                elif sigtype in (0x10, 0x11, 0x12, 0x13, 0x18, 0x1F):
                    target.flags = flags or target.flags
                    if expiry and target.key.created:
                        target.expires = target.key.created + timedelta(seconds=expiry)
    return out
