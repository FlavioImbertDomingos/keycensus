"""What a DTLS server negotiates: version, cipher suite, key exchange group, and (DTLS 1.2) its certificate.

DTLS is TLS over UDP (RFC 6347 for 1.2, RFC 9147 for 1.3): VoIP and SIP media keys (DTLS-SRTP), WebRTC,
OpenConnect and AnyConnect VPN tunnels, CoAP on IoT gateways, RDP over UDP, TURN. Python's ssl module has
no DTLS, so this module speaks just enough of it, the way tls_groups.py does for TLS 1.3: it sends a
ClientHello and reads the server's first flight, in the clear, and never completes a handshake.

* The server's address check is answered: a DTLS 1.2 HelloVerifyRequest cookie, or the cookie in a DTLS 1.3
  HelloRetryRequest, is sent back in a second ClientHello, as a real client does.
* The ClientHello is split into handshake fragments of at most 1,100 bytes, each in its own datagram, so an
  ML-KEM key share fits under any path MTU without IP fragmentation.
* DTLS 1.3 encrypts the certificate, so for a DTLS 1.3 server the certificate comes from a second offer of
  DTLS 1.2 alone, if the server still accepts it.

Probes, each a fresh ClientHello: `preference` offers DTLS 1.3 and 1.2 with the groups a current client
offers (X25519MLKEM768 first); `dtls12` offers DTLS 1.2 only; `legacy` offers DTLS 1.0 only; `support`
offers only post-quantum groups.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass, field

from . import tls_groups

DTLS10, DTLS12, DTLS13 = 0xFEFF, 0xFEFD, 0xFEFC
VERSIONS = {DTLS10: "DTLSv1.0", DTLS12: "DTLSv1.2", DTLS13: "DTLSv1.3"}
FRAGMENT = 1100  # handshake bytes per datagram

# cipher suites offered: TLS 1.3, then DTLS 1.2 AEAD and CBC suites, then RSA key transport (so a server that
# allows only that still answers and is reported)
SUITES_13 = [0x1301, 0x1302, 0x1303]
SUITES_12 = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xC009, 0xC013, 0xC00A, 0xC014,
             0x009C, 0x009D, 0x002F, 0x0035]  # fmt: skip
SUITES_LEGACY = [0xC009, 0xC013, 0xC00A, 0xC014, 0x0033, 0x0039, 0x002F, 0x0035, 0x000A]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0201, 0x0203]
CLASSICAL_GROUPS = [0x001D, 0x0017, 0x0018]


@dataclass
class DtlsReply:
    outcome: str  # selected | alert | no-answer | error
    version: str | None = None
    cipher: int | None = None
    group: str | None = None
    retry_group: str | None = None  # the group a HelloRetryRequest asked for
    cookie: str | None = None  # hvr (DTLS 1.2 HelloVerifyRequest) | hrr (DTLS 1.3 cookie) | None
    certificates: list[bytes] = field(default_factory=list)
    signature: str | None = None
    alert: int | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {"outcome": self.outcome, "version": self.version, "cipher_suite": cipher_name(self.cipher),
                "group": self.group, "address_validation": self.cookie, "detail": self.detail}  # fmt: skip


def cipher_name(code: int | None) -> str | None:
    if code is None:
        return None
    from .capture import cipher_name as name  # noqa: PLC0415 - the capture source keeps the full table

    return name(code)


# ---------------------------------------------------------------- building
def _ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def _u16list(codes: list[int]) -> bytes:
    return struct.pack("!H", 2 * len(codes)) + b"".join(struct.pack("!H", c) for c in codes)


def client_hello(server_name: str | None, versions: list[int], suites: list[int], groups: list[int],
                 shares: list[int], cookie: bytes = b"", hrr_cookie: bytes | None = None,
                 random: bytes | None = None) -> bytes:  # fmt: skip
    """The ClientHello body (without the handshake header)."""
    exts = b""
    if server_name and not server_name.replace(".", "").isdigit() and ":" not in server_name:
        name = server_name.encode()
        exts += _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    exts += _ext(10, _u16list(groups))
    exts += _ext(11, b"\x01\x00")  # ec_point_formats: uncompressed
    exts += _ext(13, _u16list(SIG_ALGS))
    exts += _ext(23, b"")  # extended_master_secret
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info, empty
    if DTLS13 in versions:
        vs = b"".join(struct.pack("!H", v) for v in versions)
        exts += _ext(43, bytes([len(vs)]) + vs)
        exts += _ext(45, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
        ks = b"".join(struct.pack("!HH", g, len(k)) + k for g in shares for k in [tls_groups.key_share(g)])
        exts += _ext(51, struct.pack("!H", len(ks)) + ks)
        if hrr_cookie is not None:
            exts += _ext(44, struct.pack("!H", len(hrr_cookie)) + hrr_cookie)
    legacy = DTLS10 if versions == [DTLS10] else DTLS12
    body = struct.pack("!H", legacy) + (random or os.urandom(32)) + b"\x00"  # no session id
    body += bytes([len(cookie)]) + cookie
    body += _u16list(suites) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    return body


def datagrams(body: bytes, message_seq: int, record_seq: int, record_version: int) -> list[bytes]:
    """The ClientHello as handshake fragments, one record per datagram."""
    out = []
    for n, off in enumerate(range(0, len(body), FRAGMENT)):
        frag = body[off : off + FRAGMENT]
        hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + struct.pack("!H", message_seq)
        hs += off.to_bytes(3, "big") + len(frag).to_bytes(3, "big") + frag
        rec = struct.pack("!BHH", 22, record_version, 0) + (record_seq + n).to_bytes(6, "big")
        out.append(rec + struct.pack("!H", len(hs)) + hs)
    return out


# ---------------------------------------------------------------- reading
class Flight:
    """The server's handshake messages, reassembled from epoch-0 records across datagrams."""

    def __init__(self) -> None:
        self.parts: dict[int, tuple[int, int, dict[int, bytes]]] = {}  # message_seq -> (type, length, fragments)
        self.alert: int | None = None
        self.encrypted = False

    def add(self, datagram: bytes) -> None:
        pos = 0
        while pos + 13 <= len(datagram):
            first = datagram[pos]
            if first & 0xE0 == 0x20:  # DTLS 1.3 unified header: an encrypted record
                self.encrypted = True
                return
            ctype, _ver, epoch = struct.unpack("!BHH", datagram[pos : pos + 5])
            length = struct.unpack("!H", datagram[pos + 11 : pos + 13])[0]
            body = datagram[pos + 13 : pos + 13 + length]
            pos += 13 + length
            if epoch != 0:
                self.encrypted = True
                continue
            if ctype == 21 and len(body) >= 2:
                self.alert = body[1]
            elif ctype == 22:
                q = 0
                while q + 12 <= len(body):
                    mtype = body[q]
                    mlen = int.from_bytes(body[q + 1 : q + 4], "big")
                    seq = struct.unpack("!H", body[q + 4 : q + 6])[0]
                    off = int.from_bytes(body[q + 6 : q + 9], "big")
                    flen = int.from_bytes(body[q + 9 : q + 12], "big")
                    self.parts.setdefault(seq, (mtype, mlen, {}))[2][off] = body[q + 12 : q + 12 + flen]
                    q += 12 + flen

    def messages(self) -> list[tuple[int, bytes]]:
        out = []
        for seq in sorted(self.parts):
            mtype, mlen, frags = self.parts[seq]
            data = b""
            while len(data) < mlen and frags.get(len(data)):
                data += frags[len(data)]
            if len(data) < mlen:
                break  # a fragment is still missing
            out.append((mtype, data[:mlen]))
        return out


def _done(msgs: list[tuple[int, bytes]], flight: Flight) -> bool:
    types = [t for t, _ in msgs]
    if 3 in types or flight.alert is not None:
        return True  # HelloVerifyRequest, or an alert
    if 2 in types:
        body = dict(msgs)[2]
        version = _server_version(body)
        return version == DTLS13 or 14 in types or flight.encrypted
    return False


def _server_version(body: bytes) -> int:
    from .capture import _extensions  # noqa: PLC0415

    legacy = struct.unpack("!H", body[:2])[0]
    p = 35 + body[34] + 3
    ext = _extensions(body[p + 2 : p + 2 + struct.unpack("!H", body[p : p + 2])[0]]) if p + 2 <= len(body) else {}
    return struct.unpack("!H", ext[43][:2])[0] if 43 in ext and len(ext[43]) >= 2 else legacy


def _exchange(sock: socket.socket, datagrams_out: list[bytes], timeout: float) -> Flight:
    for d in datagrams_out:
        sock.send(d)
    flight = Flight()
    deadline = time.monotonic() + timeout
    resent = False
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, min(1.0, deadline - time.monotonic())))
        try:
            flight.add(sock.recv(65535))
        except TimeoutError:
            if not flight.parts and not resent:  # a lost datagram: DTLS clients retransmit after 1 s
                for d in datagrams_out:
                    sock.send(d)
                resent = True
            elif flight.parts:
                break  # what came is all that will come
            continue
        except OSError as exc:  # ICMP port unreachable
            raise ConnectionRefusedError(str(exc)) from exc
        if _done(flight.messages(), flight):
            break
    return flight


def probe(host: str, port: int, timeout: float = 5.0, versions: list[int] | None = None,
          groups: list[int] | None = None, shares: list[int] | None = None, server_name: str | None = None
          ) -> DtlsReply:  # fmt: skip
    """One ClientHello (two with the server's cookie), and what the server's first flight says."""
    from .capture import parse_certificates, parse_server_hello, parse_server_key_exchange  # noqa: PLC0415

    versions = versions or [DTLS13, DTLS12]
    groups = groups or [0x11EC, *CLASSICAL_GROUPS]
    shares = shares if shares is not None else ([g for g in groups if g in (0x11EC, 0x001D)][:2] or groups[:1])
    suites = (SUITES_13 if DTLS13 in versions else []) + (SUITES_LEGACY if versions == [DTLS10] else SUITES_12)
    record_version = DTLS10 if versions == [DTLS10] else DTLS12  # DTLS 1.3 ClientHellos say 1.2 here too
    sni = server_name or tls_groups.sni_for(host)
    random = os.urandom(32)
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((host, port))
        cookie, hrr_cookie, seq, rseq = b"", None, 0, 0
        reply = DtlsReply("no-answer", detail="no DTLS answer on this UDP port")
        for _ in range(3):
            body = client_hello(sni, versions, suites, groups, shares, cookie, hrr_cookie, random)
            out = datagrams(body, seq, rseq, record_version)
            flight = _exchange(sock, out, timeout)
            seq, rseq = seq + 1, rseq + len(out)
            if flight.alert is not None and not flight.parts:
                return DtlsReply("alert", alert=flight.alert, cookie=reply.cookie, detail=f"alert {flight.alert}")
            msgs = flight.messages()
            if not msgs:
                return reply
            kinds = dict(msgs)
            if 3 in kinds:  # HelloVerifyRequest: version, then the cookie
                cookie = kinds[3][3 : 3 + kinds[3][2]]
                reply.cookie = "hvr"
                continue
            if 2 not in kinds:
                return DtlsReply("error", detail="no ServerHello in the reply")
            sh = parse_server_hello(kinds[2])
            version = _server_version(kinds[2])
            if sh.retry:  # DTLS 1.3 HelloRetryRequest: a cookie, a group, or both
                from .capture import _extensions  # noqa: PLC0415

                b = kinds[2]
                p = 35 + b[34] + 3
                ext = _extensions(b[p + 2 : p + 2 + struct.unpack("!H", b[p : p + 2])[0]])
                if 44 in ext:
                    hrr_cookie = ext[44][2 : 2 + struct.unpack("!H", ext[44][:2])[0]]
                    reply.cookie = "hrr"
                if sh.group:
                    reply.retry_group = sh.group
                    shares = [tls_groups.BY_NAME.get(sh.group.lower(), shares[0] if shares else 0x001D)]
                continue
            reply = DtlsReply("selected", VERSIONS.get(version, f"0x{version:04x}"),
                              struct.unpack("!H", kinds[2][35 + kinds[2][34] : 37 + kinds[2][34]])[0],
                              sh.group, reply.retry_group, reply.cookie)  # fmt: skip
            if version != DTLS13:
                if 11 in kinds:
                    reply.certificates = parse_certificates(kinds[11])
                if 12 in kinds:
                    reply.group, reply.signature = parse_server_key_exchange(kinds[12], cipher_name(reply.cipher))
                if reply.group is None and (cipher_name(reply.cipher) or "").startswith("TLS_RSA_WITH"):
                    reply.group = "RSA"
            return reply
        return DtlsReply("error", cookie=reply.cookie, detail="the server kept asking for a cookie")
    finally:
        sock.close()


@dataclass
class DtlsInfo:
    preference: DtlsReply
    dtls12: DtlsReply | None = None
    legacy: DtlsReply | None = None
    support: DtlsReply | None = None

    @property
    def certificates(self) -> list[bytes]:
        return self.preference.certificates or (self.dtls12.certificates if self.dtls12 else [])

    def to_dict(self) -> dict:
        return {k: v.to_dict() for k, v in (("preference", self.preference), ("dtls12", self.dtls12),
                                            ("legacy", self.legacy), ("support", self.support)) if v}  # fmt: skip


def assess(host: str, port: int, timeout: float = 5.0, probe_legacy: bool = True, probe_pqc: bool = True,
           server_name: str | None = None) -> DtlsInfo:  # fmt: skip
    pref = probe(host, port, timeout, server_name=server_name)
    if pref.outcome == "no-answer":
        raise TimeoutError(pref.detail)
    info = DtlsInfo(pref)

    def again(**kw) -> DtlsReply:  # a follow-up offer that goes unanswered is a result, not a failure
        try:
            return probe(host, port, timeout, server_name=server_name, **kw)
        except OSError as exc:
            return DtlsReply("error", detail=str(exc) or type(exc).__name__)

    if pref.version == "DTLSv1.3":  # the certificate is encrypted: see whether 1.2 still answers, and with which
        info.dtls12 = again(versions=[DTLS12], groups=CLASSICAL_GROUPS)
    if probe_legacy:
        info.legacy = again(versions=[DTLS10], groups=CLASSICAL_GROUPS)
    if probe_pqc and pref.version == "DTLSv1.3" and tls_groups.group_kind(pref.group or "") == "classical":
        info.support = again(groups=[0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202], shares=[0x11EC], versions=[DTLS13])
    return info
