"""Which TLS 1.3 key exchange does a server pick over QUIC (HTTP/3)?

HTTP/3 runs TLS 1.3 inside QUIC on UDP, often in a different stack from the TLS on TCP port 443 (a
separate QUIC module, quic-go in Caddy, a CDN's QUIC edge), so its key exchange can differ from what
`tls_groups` reads over TCP. Browsers try HTTP/3 as soon as a site advertises it, so for many sites
most traffic takes the QUIC path.

QUIC encrypts even its first packets, but with keys anyone can derive from the connection ID the
client chose (RFC 9001 section 5.2). So this module speaks just enough QUIC version 1 to read the
server's answer: it sends a ClientHello in Initial packets, decrypts the server's Initial packets
and reads the ServerHello (or HelloRetryRequest) in their CRYPTO frames, which names the group and
cipher suite. It follows a Retry, then stops. No handshake is completed, no HTTP request is sent and
no key is kept. The ClientHello is the one `tls_groups` sends, with the ALPN and QUIC transport
parameter extensions QUIC requires.

References: RFC 9000 (QUIC), RFC 9001 (TLS in QUIC: initial keys, header protection), RFC 9114
(HTTP/3, ALPN "h3").
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import tls_groups

V1 = 0x00000001
V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
MIN_DATAGRAM = 1200  # RFC 9000 14.1: a client pads every datagram carrying an Initial to at least this
_CHUNK = 1000  # ClientHello bytes per Initial packet; an X25519MLKEM768 ClientHello needs two
VERSIONS = {0x00000001: "1", 0x6B3343CF: "2"}

# CONNECTION_CLOSE codes a server may answer with (RFC 9000 20.1; 0x01xx are TLS alerts, RFC 9001 4.8)
CLOSE_CODES = {0x0A: "PROTOCOL_VIOLATION", 0x08: "TRANSPORT_PARAMETER_ERROR", 0x0D: "CRYPTO_BUFFER_EXCEEDED",
               0x0178: "TLS alert no_application_protocol", 0x0128: "TLS alert handshake_failure",
               0x0146: "TLS alert protocol_version"}  # fmt: skip


# ---------------------------------------------------------------- varints and keys
def varint(n: int) -> bytes:
    if n < 0x40:
        return bytes([n])
    if n < 0x4000:
        return struct.pack("!H", 0x4000 | n)
    if n < 0x40000000:
        return struct.pack("!I", 0x80000000 | n)
    return struct.pack("!Q", 0xC000000000000000 | n)


def read_varint(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    size = 1 << (first >> 6)
    if pos + size > len(data):
        raise ValueError("truncated varint")
    value = first & 0x3F
    for b in data[pos + 1 : pos + size]:
        value = (value << 8) | b
    return value, pos + size


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    """HKDF-Expand-Label from TLS 1.3 (RFC 8446 7.1) with an empty context, SHA-256."""
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        h = hmac.HMAC(secret, hashes.SHA256())
        h.update(block + info + bytes([i]))
        block = h.finalize()
        out += block
        i += 1
    return out[:length]


@dataclass
class InitialKeys:
    key: bytes
    iv: bytes
    hp: bytes


def initial_keys(dcid: bytes, side: str) -> InitialKeys:
    """The Initial packet protection keys for `side` ("client" or "server"), RFC 9001 5.2."""
    initial = _hkdf_extract(V1_SALT, dcid)
    secret = _hkdf_expand_label(initial, f"{side} in", 32)
    return InitialKeys(
        _hkdf_expand_label(secret, "quic key", 16),
        _hkdf_expand_label(secret, "quic iv", 12),
        _hkdf_expand_label(secret, "quic hp", 16),
    )


def _hp_mask(hp: bytes, sample: bytes) -> bytes:
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    return enc.update(sample) + enc.finalize()


def _nonce(iv: bytes, pn: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big"), strict=True))


# ---------------------------------------------------------------- client Initial packets
def transport_parameters(scid: bytes) -> bytes:
    """The quic_transport_parameters extension (0x39) body: modest limits and our source connection ID."""

    def param(pid: int, value: bytes) -> bytes:
        return varint(pid) + varint(len(value)) + value

    return b"".join([
        param(0x01, varint(10_000)),  # max_idle_timeout, ms
        param(0x04, varint(1 << 20)),  # initial_max_data
        param(0x05, varint(1 << 18)),  # initial_max_stream_data_bidi_local
        param(0x06, varint(1 << 18)),  # initial_max_stream_data_bidi_remote
        param(0x07, varint(1 << 18)),  # initial_max_stream_data_uni
        param(0x08, varint(16)),  # initial_max_streams_bidi
        param(0x09, varint(16)),  # initial_max_streams_uni
        param(0x0F, scid),  # initial_source_connection_id (RFC 9000 7.3, required)
    ])  # fmt: skip


def quic_client_hello(server_name: str | None, scid: bytes, alpn: str = "h3") -> bytes:
    a = alpn.encode()
    alpn_body = struct.pack("!H", len(a) + 1) + bytes([len(a)]) + a
    extra = tls_groups._ext(0x0010, alpn_body) + tls_groups._ext(0x0039, transport_parameters(scid))
    return tls_groups.client_hello_message(server_name, tls_groups.PREFERENCE_OFFER, [0x11EC, 0x001D],
                                           extra_extensions=extra, session_id=False)  # fmt: skip


def protect_initial(keys: InitialKeys, dcid: bytes, scid: bytes, token: bytes, pn: int, payload: bytes,
                    pad_to: int = MIN_DATAGRAM, server: bool = False) -> bytes:  # fmt: skip
    """One protected Initial packet carrying `payload` (frames), padded so the datagram is `pad_to` bytes."""
    pn_len = 4
    first = 0xC0 | (pn_len - 1)
    head = bytes([first]) + struct.pack("!I", V1) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    if not server:
        head += varint(len(token)) + token
    fixed = len(head) + 2 + pn_len + 16
    if len(payload) + fixed < pad_to:
        payload += b"\x00" * (pad_to - fixed - len(payload))  # PADDING frames
    header = head + struct.pack("!H", 0x4000 | (pn_len + len(payload) + 16)) + pn.to_bytes(pn_len, "big")
    sealed = AESGCM(keys.key).encrypt(_nonce(keys.iv, pn), payload, header)
    pn_off = len(header) - pn_len
    mask = _hp_mask(keys.hp, sealed[4 - pn_len : 20 - pn_len])
    out = bytearray(header + sealed)
    out[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        out[pn_off + i] ^= mask[1 + i]
    return bytes(out)


def crypto_frame(offset: int, data: bytes) -> bytes:
    return b"\x06" + varint(offset) + varint(len(data)) + data


# ---------------------------------------------------------------- server packets
@dataclass
class Packet:
    kind: str  # initial | handshake | retry | version-negotiation | zero-rtt | short
    version: int = 0
    dcid: bytes = b""
    scid: bytes = b""
    token: bytes = b""
    payload: bytes = b""  # decrypted frames (Initial only)
    versions: tuple[int, ...] = ()


def split_datagram(data: bytes, keys: InitialKeys | None) -> list[Packet]:
    """The packets coalesced in one datagram; Initial payloads decrypted with `keys` (RFC 9000 12.2)."""
    out: list[Packet] = []
    pos = 0
    while pos < len(data):
        first = data[pos]
        if not first & 0x80:
            out.append(Packet("short"))
            break
        version = struct.unpack("!I", data[pos + 1 : pos + 5])[0]
        p = pos + 5
        dcid = data[p + 1 : p + 1 + data[p]]
        p += 1 + data[p]
        scid = data[p + 1 : p + 1 + data[p]]
        p += 1 + data[p]
        if version == 0:
            vs = tuple(struct.unpack("!I", data[i : i + 4])[0] for i in range(p, len(data) - 3, 4))
            out.append(Packet("version-negotiation", 0, dcid, scid, versions=vs))
            break
        ptype = (first >> 4) & 0x03
        if ptype == 3:
            out.append(Packet("retry", version, dcid, scid, token=data[p : len(data) - 16]))
            break
        token = b""
        if ptype == 0:
            tlen, p = read_varint(data, p)
            token, p = data[p : p + tlen], p + tlen
        length, p = read_varint(data, p)
        end = p + length
        if end > len(data):
            break
        kind = {0: "initial", 1: "zero-rtt", 2: "handshake"}[ptype]
        payload = b""
        if kind == "initial" and keys is not None:
            payload = _unprotect(data[pos:end], p - pos, keys)
        out.append(Packet(kind, version, dcid, scid, token, payload))
        pos = end
    return out


def _unprotect(packet: bytes, pn_off: int, keys: InitialKeys) -> bytes:
    mask = _hp_mask(keys.hp, packet[pn_off + 4 : pn_off + 20])
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(packet[pn_off + i] ^ mask[1 + i] for i in range(pn_len))
    header = bytes([first]) + packet[1:pn_off] + pn_bytes
    pn = int.from_bytes(pn_bytes, "big")  # Initial packet numbers from a fresh server start at 0: no truncation
    try:
        return AESGCM(keys.key).decrypt(_nonce(keys.iv, pn), packet[pn_off + pn_len :], header)
    except Exception:  # noqa: BLE001 - InvalidTag: not for us, or damaged
        return b""


def frames(payload: bytes) -> tuple[list[tuple[int, bytes]], tuple[int, str] | None]:
    """(CRYPTO frames as (offset, data), CONNECTION_CLOSE as (code, reason) or None)."""
    crypto: list[tuple[int, bytes]] = []
    close = None
    pos = 0
    while pos < len(payload):
        ftype, pos = read_varint(payload, pos)
        if ftype in (0x00, 0x01):  # PADDING, PING
            continue
        if ftype in (0x02, 0x03):  # ACK
            _, pos = read_varint(payload, pos)
            _, pos = read_varint(payload, pos)
            count, pos = read_varint(payload, pos)
            _, pos = read_varint(payload, pos)
            for _ in range(count):
                _, pos = read_varint(payload, pos)
                _, pos = read_varint(payload, pos)
            if ftype == 0x03:
                for _ in range(3):
                    _, pos = read_varint(payload, pos)
        elif ftype == 0x06:
            off, pos = read_varint(payload, pos)
            n, pos = read_varint(payload, pos)
            crypto.append((off, payload[pos : pos + n]))
            pos += n
        elif ftype in (0x1C, 0x1D):
            code, pos = read_varint(payload, pos)
            if ftype == 0x1C:
                _, pos = read_varint(payload, pos)
            n, pos = read_varint(payload, pos)
            close = (code, payload[pos : pos + n].decode("utf-8", "replace"))
            pos += n
        else:
            break  # a frame an Initial should not carry: stop reading this packet
    return crypto, close


# ---------------------------------------------------------------- the probe
@dataclass
class QuicReply:
    outcome: str  # selected | retry | closed | version-negotiation | no-answer | error
    version: str | None = None
    group: int | None = None
    cipher: int | None = None
    address_validation: bool = False  # the server sent a Retry before answering
    detail: str = ""

    @property
    def group_name(self) -> str | None:
        return tls_groups.group_name(self.group) if self.group is not None else None

    @property
    def cipher_name(self) -> str | None:
        return tls_groups.CIPHERS.get(self.cipher, f"0x{self.cipher:04x}") if self.cipher is not None else None

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome,
            "quic_version": self.version,
            "group": self.group_name,
            "cipher_suite": self.cipher_name,
            "address_validation": self.address_validation,
            "detail": self.detail,
        }


def _initial_datagrams(hello: bytes, dcid: bytes, scid: bytes, token: bytes, keys: InitialKeys) -> list[bytes]:
    out = []
    for pn, off in enumerate(range(0, len(hello), _CHUNK)):
        out.append(protect_initial(keys, dcid, scid, token, pn, crypto_frame(off, hello[off : off + _CHUNK])))
    return out


def _close_datagram(dcid: bytes, scid: bytes, token: bytes, keys: InitialKeys, pn: int) -> bytes:
    """CONNECTION_CLOSE (NO_ERROR) so the server can drop its state at once instead of waiting it out."""
    return protect_initial(keys, dcid, scid, token, pn, b"\x1c\x00\x00\x00")


def probe(host: str, port: int = 443, timeout: float = 5.0, server_name: str | None = None,
          alpn: str = "h3") -> QuicReply:  # fmt: skip
    """Send a ClientHello over QUIC v1 and read the group and cipher suite the server picks."""
    sni = server_name if server_name is not None else tls_groups.sni_for(host)
    scid = os.urandom(8)
    dcid = os.urandom(8)
    token = b""
    retried = False
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except OSError as exc:
        return QuicReply("error", detail=f"{type(exc).__name__}: {exc}")
    family, _, _, _, addr = infos[0]
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        hello = quic_client_hello(sni, scid, alpn)
        for _attempt in range(2):  # the first attempt, and one more after a Retry
            ckeys, skeys = initial_keys(dcid, "client"), initial_keys(dcid, "server")
            sent = _initial_datagrams(hello, dcid, scid, token, ckeys)
            try:
                for d in sent:
                    sock.sendto(d, addr)
                reply = _read(sock, skeys, scid, accept_retry=not retried)
            except OSError as exc:
                return QuicReply("error", address_validation=retried, detail=f"{type(exc).__name__}: {exc}")
            if reply.outcome == "retry-packet" and not retried:
                retried, token, dcid = True, reply.token, reply.new_dcid
                continue
            out = reply.result
            out.address_validation = retried
            if out.outcome in ("selected", "retry") and reply.server_cid:
                try:
                    sock.sendto(_close_datagram(reply.server_cid, scid, token, ckeys, len(sent)), addr)
                except OSError:
                    pass
            return out
    return QuicReply("error", address_validation=True, detail="no answer after the Retry")


@dataclass
class _Read:
    outcome: str
    result: QuicReply
    token: bytes = b""
    new_dcid: bytes = b""
    server_cid: bytes = b""


def _read(sock: socket.socket, skeys: InitialKeys, scid: bytes, accept_retry: bool = True) -> _Read:
    stream: dict[int, bytes] = {}
    server_cid = b""
    while True:
        try:
            data, _ = sock.recvfrom(65535)
        except TimeoutError:
            if stream:
                return _Read("done", QuicReply("error", "1", detail="ServerHello incomplete before the timeout"))
            return _Read("done", QuicReply("no-answer", detail="no QUIC answer on this UDP port"))
        try:
            packets = split_datagram(data, skeys)
        except (IndexError, ValueError, struct.error):
            continue
        for pkt in packets:
            if pkt.dcid and pkt.dcid != scid:
                continue
            if pkt.kind == "version-negotiation":
                names = ", ".join(VERSIONS.get(v, f"0x{v:08x}") for v in pkt.versions)
                return _Read("done", QuicReply("version-negotiation", detail=f"server offers QUIC {names}, not 1"))
            if pkt.kind == "retry":
                if not accept_retry:
                    continue  # one Retry per Initial datagram we sent: the rest are copies (RFC 9000 17.2.5.2)
                return _Read("retry-packet", QuicReply("error"), token=pkt.token, new_dcid=pkt.scid)
            if pkt.kind != "initial" or not pkt.payload:
                continue
            server_cid = pkt.scid
            crypto, close = frames(pkt.payload)
            for off, chunk in crypto:
                stream[off] = chunk
            if close is not None and not stream:
                code, reason = close
                what = CLOSE_CODES.get(code, f"0x{code:x}")
                return _Read("done", QuicReply("closed", "1", detail=f"{what}{': ' + reason if reason else ''}"))
            hs = _contiguous(stream)
            if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
                r = tls_groups.parse_server_reply(rec)
                result = QuicReply(r.outcome if r.outcome in ("selected", "retry") else "error", "1",
                                   r.group, r.cipher, detail=r.detail)  # fmt: skip
                return _Read("done", result, server_cid=server_cid)


def _contiguous(stream: dict[int, bytes]) -> bytes:
    out = b""
    while len(out) in stream:
        out += stream[len(out)]
    return out
