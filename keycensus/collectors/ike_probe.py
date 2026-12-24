"""Read what an IKEv2 VPN gateway accepts from its answer to IKE_SA_INIT, before any authentication.

IKE_SA_INIT (RFC 7296) is the first exchange of IKEv2 and is sent in the clear: the initiator offers
proposals of encryption, PRF, integrity and key exchange (Diffie-Hellman) transforms, and the gateway answers
with the one it chose. With RFC 9370 the proposal can carry Additional Key Exchange transforms (ADDKE1..7,
transform types 6 to 12); a gateway that picks ML-KEM there (transform IDs 35, 36, 37 for ML-KEM-512, -768
and -1024) runs it in IKE_INTERMEDIATE after this exchange, which makes the IKE SA a hybrid.

The probe sends at most four IKE_SA_INIT requests per gateway, each answered by itself:

* a modern offer (AES-GCM, ChaCha20-Poly1305 or AES-CBC with SHA-2; X25519, P-384, P-256, MODP 3072 or 2048;
  ML-KEM-768, -1024 or -512 as ADDKE1, or none) to learn what the gateway prefers and whether it adds ML-KEM
* with `probe_weak`, three offers that each allow only weak transforms of one kind (Diffie-Hellman groups
  MODP 768, 1024 and 1536; DES and 3DES; MD5 and SHA-1) and anything for the rest, so the gateway accepts
  one only if it would really use that weak transform

A gateway that wants another group answers INVALID_KE_PAYLOAD with the group it wants, and one under load
answers with a COOKIE; the probe then repeats that one request as RFC 7296 says. It never sends IKE_AUTH,
never authenticates, and never sends anything after a gateway's answer: the half-open SA it leaves times out
on the gateway as any unanswered initiator's does.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import asdict, dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519

IKE_SA_INIT = 34
FLAG_INITIATOR, FLAG_RESPONSE = 0x08, 0x20
PL_SA, PL_KE, PL_NONCE, PL_NOTIFY = 33, 34, 40, 41
NO_PROPOSAL_CHOSEN, INVALID_KE_PAYLOAD, COOKIE = 14, 17, 16390
FRAGMENTATION_SUPPORTED, INTERMEDIATE_SUPPORTED = 16430, 16438
T_ENCR, T_PRF, T_INTEG, T_KE = 1, 2, 3, 4
ADDKE_TYPES = range(6, 13)
KEY_LENGTH_ATTR = 14

ENCR = {2: "des", 3: "3des", 12: "aes-cbc", 13: "aes-ctr", 18: "aes-gcm-8", 19: "aes-gcm-12", 20: "aes-gcm-16",
        28: "chacha20-poly1305"}  # fmt: skip
PRF = {1: "hmac-md5", 2: "hmac-sha1", 5: "hmac-sha2-256", 6: "hmac-sha2-384", 7: "hmac-sha2-512"}
INTEG = {1: "hmac-md5-96", 2: "hmac-sha1-96", 12: "hmac-sha2-256-128", 13: "hmac-sha2-384-192",
         14: "hmac-sha2-512-256"}  # fmt: skip
GROUPS = {0: "none", 1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096",
          19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519", 32: "curve448", 35: "ml-kem-512",
          36: "ml-kem-768", 37: "ml-kem-1024"}  # fmt: skip
MODP_BYTES = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512}
ML_KEM = {35, 36, 37}
WEAK_GROUPS = {1, 2, 5}
WEAK = {"des", "3des", "hmac-md5", "hmac-sha1", "hmac-md5-96", "hmac-sha1-96", "modp768", "modp1024", "modp1536"}

AEAD = [(T_ENCR, 20, 256), (T_ENCR, 20, 128), (T_ENCR, 28, None)]
CBC = [(T_ENCR, 12, 256), (T_ENCR, 12, 128)]
PRFS = [(T_PRF, 7, None), (T_PRF, 6, None), (T_PRF, 5, None)]
INTEGS = [(T_INTEG, 14, None), (T_INTEG, 13, None), (T_INTEG, 12, None)]
MODERN_KE = [(T_KE, g, None) for g in (31, 20, 19, 15, 14, 21)]
ADDKE1 = [(6, g, None) for g in (36, 37, 35, 0)]
OLD_ENCR = [(T_ENCR, 3, None), (T_ENCR, 2, None)]
OLD_PRF = [(T_PRF, 2, None), (T_PRF, 1, None)]
OLD_INTEG = [(T_INTEG, 2, None), (T_INTEG, 1, None)]
OLD_KE = [(T_KE, g, None) for g in (2, 5, 1)]
ANY_KE = [*MODERN_KE, *OLD_KE]
# Each weak offer restricts one kind of transform to weak ones and offers everything else, so a gateway
# whose only weak proposal mixes kinds (3des-sha1-modp1024) still matches one of them.
WEAK_OFFERS = {
    "weak-groups": (
        [[*AEAD, *PRFS, *OLD_PRF, *OLD_KE], [*CBC, *OLD_ENCR, *PRFS, *OLD_PRF, *INTEGS, *OLD_INTEG, *OLD_KE]],
        2,
    ),
    "weak-ciphers": ([[*OLD_ENCR, *PRFS, *OLD_PRF, *INTEGS, *OLD_INTEG, *ANY_KE]], 31),
    "weak-hashes": ([[*AEAD, *OLD_PRF, *ANY_KE], [*CBC, *OLD_ENCR, *OLD_PRF, *OLD_INTEG, *ANY_KE]], 31),
}


class IkeError(OSError):
    """No usable IKEv2 answer: nothing came back, or what came back is not IKE_SA_INIT."""


@dataclass
class Chosen:
    encryption: str | None = None
    key_length: int | None = None
    prf: str | None = None
    integrity: str | None = None
    group: str | None = None
    additional: list[str] = field(default_factory=list)

    @property
    def key_exchange(self) -> str | None:
        """'curve25519' or, with ML-KEM as an additional key exchange, 'curve25519+ml-kem-768'."""
        pq = [a for a in self.additional if a.startswith("ml-kem")]
        return "+".join([self.group, *pq]) if self.group and pq else self.group

    @property
    def names(self) -> list[str]:
        enc = f"{self.encryption}-{self.key_length}" if self.encryption and self.key_length else self.encryption
        return [n for n in (enc, self.prf, self.integrity, self.group, *self.additional) if n and n != "none"]


@dataclass
class IkeInfo:
    chosen: Chosen
    weak_accepted: list[str] = field(default_factory=list)
    refused: dict[str, str] = field(default_factory=dict)  # offer -> the gateway's error
    fragmentation: bool = False
    intermediate: bool = False
    cookie: bool = False
    requests: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["chosen"]["key_exchange"] = self.chosen.key_exchange
        return d


# --------------------------------------------------------------------- encoding
def _transform(t: int, tid: int, keylen: int | None, last: bool) -> bytes:
    attrs = struct.pack(">HH", 0x8000 | KEY_LENGTH_ATTR, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), t, 0, tid) + attrs


def _proposal(num: int, transforms: list[tuple[int, int, int | None]], last: bool) -> bytes:
    body = b"".join(_transform(t, i, k, n == len(transforms) - 1) for n, (t, i, k) in enumerate(transforms))
    return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def _ke_value(group: int) -> bytes:
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    if group == 32:
        return x448.X448PrivateKey.generate().public_key().public_bytes_raw()
    if group in (19, 20, 21):
        curve = {19: ec.SECP256R1(), 20: ec.SECP384R1(), 21: ec.SECP521R1()}[group]
        point = ec.generate_private_key(curve).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)  # fmt: skip
        return point[1:]  # RFC 5903: x and y, without the 04 prefix
    if group in MODP_BYTES:  # every RFC 2409 / 3526 prime starts with 64 one bits, so this is below it
        return b"\x7f" + os.urandom(MODP_BYTES[group] - 1)
    raise ValueError(f"cannot make a key exchange value for group {group}")


def _payload(kind_next: int, body: bytes) -> bytes:
    return struct.pack(">BBH", kind_next, 0, 4 + len(body)) + body


def build(spi: bytes, proposals: list[list[tuple[int, int, int | None]]], group: int,
          cookie: bytes | None = None) -> bytes:  # fmt: skip
    sa = b"".join(_proposal(i + 1, p, i == len(proposals) - 1) for i, p in enumerate(proposals))
    ke = struct.pack(">HH", group, 0) + _ke_value(group)
    parts: list[tuple[int, bytes]] = []
    if cookie is not None:
        parts.append((PL_NOTIFY, struct.pack(">BBH", 0, 0, COOKIE) + cookie))
    parts += [(PL_SA, sa), (PL_KE, ke), (PL_NONCE, os.urandom(32)),
              # RFC 9370 needs INTERMEDIATE support to offer additional key exchanges; fragmentation as clients do
              (PL_NOTIFY, struct.pack(">BBH", 0, 0, INTERMEDIATE_SUPPORTED)),
              (PL_NOTIFY, struct.pack(">BBH", 0, 0, FRAGMENTATION_SUPPORTED))]  # fmt: skip
    body = b""
    for i, (_kind, data) in enumerate(parts):
        nxt = parts[i + 1][0] if i + 1 < len(parts) else 0
        body += _payload(nxt, data)
    header = spi + b"\x00" * 8 + struct.pack(">BBBBII", parts[0][0], 0x20, IKE_SA_INIT, FLAG_INITIATOR, 0,
                                             28 + len(body))  # fmt: skip
    return header + body


# --------------------------------------------------------------------- decoding
@dataclass
class Answer:
    proposal: list[tuple[int, int, int | None]] | None = None
    notify: dict[int, bytes] = field(default_factory=dict)
    ke_group: int | None = None


def notify_types(msg: bytes) -> set[int]:
    """The notify types in any IKEv2 message (request or response); an empty set for anything malformed."""
    out: set[int] = set()
    if len(msg) < 28:
        return out
    nxt, length, p = msg[16], min(struct.unpack(">I", msg[24:28])[0], len(msg)), 28
    while nxt and p + 4 <= length:
        kind, (nxt, _crit, plen) = nxt, struct.unpack(">BBH", msg[p : p + 4])
        if plen < 4:
            break
        if kind == PL_NOTIFY and plen >= 8:
            out.add(struct.unpack(">H", msg[p + 6 : p + 8])[0])
        p += plen
    return out


def parse(spi: bytes, msg: bytes) -> Answer:
    if len(msg) < 28 or msg[:8] != spi:
        raise IkeError("not an answer to this request")
    nxt, version, exchange, flags, _mid, length = struct.unpack(">BBBBII", msg[16:28])
    if version >> 4 != 2 or exchange != IKE_SA_INIT or not flags & FLAG_RESPONSE or length > len(msg):
        raise IkeError("not an IKEv2 IKE_SA_INIT response")
    out, p = Answer(), 28
    while nxt and p + 4 <= length:
        kind, (nxt, _crit, plen) = nxt, struct.unpack(">BBH", msg[p : p + 4])
        body = msg[p + 4 : p + plen]
        if plen < 4 or p + plen > length:
            raise IkeError("truncated payload")
        if kind == PL_NOTIFY and len(body) >= 4:
            spi_size, ntype = body[1], struct.unpack(">H", body[2:4])[0]
            out.notify[ntype] = body[4 + spi_size :]
        elif kind == PL_KE and len(body) >= 2:
            out.ke_group = struct.unpack(">H", body[:2])[0]
        elif kind == PL_SA and len(body) >= 8:
            _more, _r, _plen, _num, _proto, spi_size, count = struct.unpack(">BBHBBBB", body[:8])
            q, chosen = 8 + spi_size, []
            for _ in range(count):
                _m, _r, tlen, t, _r2, tid = struct.unpack(">BBHBBH", body[q : q + 8])
                keylen = None
                a = q + 8
                while a + 4 <= q + tlen:
                    at, av = struct.unpack(">HH", body[a : a + 4])
                    if at & 0x8000 and at & 0x7FFF == KEY_LENGTH_ATTR:
                        keylen = av
                    a += 4 if at & 0x8000 else 4 + av
                chosen.append((t, tid, keylen))
                q += tlen
            out.proposal = chosen
        p += plen
    return out


def chosen_from(proposal: list[tuple[int, int, int | None]]) -> Chosen:
    c = Chosen()
    for t, tid, keylen in proposal:
        if t == T_ENCR:
            c.encryption, c.key_length = ENCR.get(tid, f"encr-{tid}"), keylen
        elif t == T_PRF:
            c.prf = PRF.get(tid, f"prf-{tid}")
        elif t == T_INTEG:
            c.integrity = INTEG.get(tid, f"integ-{tid}")
        elif t == T_KE:
            c.group = GROUPS.get(tid, f"group-{tid}")
        elif t in ADDKE_TYPES:
            c.additional.append(GROUPS.get(tid, f"group-{tid}"))
    return c


# --------------------------------------------------------------------- the exchange
class _Gateway:
    def __init__(self, host: str, port: int, timeout: float):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self.addr = (host, port)
        # RFC 3948: off port 500 (4500, or any other port) IKE carries a non-ESP marker, as gateways expect
        self.marker = b"" if port == 500 else b"\x00\x00\x00\x00"
        self.requests = 0
        self.cookie_used = False

    def close(self) -> None:
        self.sock.close()

    def ask(self, proposals, group: int) -> Answer:
        """One IKE_SA_INIT, repeated as RFC 7296 says for a COOKIE and for INVALID_KE_PAYLOAD (a gateway under
        load can ask for a cookie again after the group changes: at most five requests in all)."""
        spi, cookie = os.urandom(8), None
        for _ in range(5):
            self.sock.sendto(self.marker + build(spi, proposals, group, cookie), self.addr)
            self.requests += 1
            msg = self._receive(spi)
            ans = parse(spi, msg)
            if COOKIE in ans.notify and cookie is None:
                cookie, self.cookie_used = ans.notify[COOKIE], True
                continue
            want = ans.notify.get(INVALID_KE_PAYLOAD)
            if want and len(want) >= 2 and struct.unpack(">H", want[:2])[0] != group:
                group = struct.unpack(">H", want[:2])[0]
                if group not in GROUPS or group in ML_KEM or group == 0:
                    return ans
                spi, cookie = os.urandom(8), None  # a new initiator SPI for the new request
                continue
            return ans
        return ans

    def _receive(self, spi: bytes) -> bytes:
        while True:
            try:
                data, _ = self.sock.recvfrom(65535)
            except TimeoutError as exc:
                raise IkeError("no IKE answer (UDP: filtered, or no IKEv2 service)") from exc
            if self.marker and data.startswith(self.marker):
                data = data[4:]
            if data[:8] == spi:
                return data


def _error(ans: Answer) -> str:
    for code, name in ((NO_PROPOSAL_CHOSEN, "NO_PROPOSAL_CHOSEN"), (INVALID_KE_PAYLOAD, "INVALID_KE_PAYLOAD")):
        if code in ans.notify:
            return name
    errors = [t for t in ans.notify if t < 16384]
    return f"notify {errors[0]}" if errors else "no proposal in the answer"


def probe(host: str, port: int = 500, timeout: float = 5.0, probe_weak: bool = True) -> IkeInfo:
    gw = _Gateway(host, port, timeout)
    try:
        modern = [[*AEAD, *PRFS, *MODERN_KE, *ADDKE1], [*CBC, *PRFS, *INTEGS, *MODERN_KE, *ADDKE1]]
        ans = gw.ask(modern, 31)
        refused: dict[str, str] = {}
        accepted = [ans] if ans.proposal else []
        if ans.proposal is None:
            refused["modern"] = _error(ans)
        weak: list[str] = []
        if probe_weak:
            for label, (offer, group) in WEAK_OFFERS.items():
                a = gw.ask(offer, group)
                if a.proposal:
                    accepted.append(a)
                    weak += [n for n in chosen_from(a.proposal).names if n in WEAK]
                else:
                    refused[label] = _error(a)
        if not accepted:
            raise IkeError(f"the gateway refused every offer ({', '.join(sorted(set(refused.values())))})")
        first = accepted[0]
        chosen = chosen_from(first.proposal)
        weak += [n for n in chosen.names if n in WEAK]
        info = IkeInfo(chosen=chosen, refused=refused,
                       fragmentation=FRAGMENTATION_SUPPORTED in first.notify,
                       intermediate=INTERMEDIATE_SUPPORTED in first.notify)  # fmt: skip
        info.weak_accepted = sorted(set(weak))
        info.cookie, info.requests = gw.cookie_used, gw.requests
        return info
    finally:
        gw.close()
