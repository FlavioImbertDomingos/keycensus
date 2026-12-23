"""OPC UA GetEndpoints over UA TCP (OPC 10000-6), with no session and no credentials.

Every OPC UA server answers GetEndpoints on a secure channel opened with the None security policy: it is how
a client learns which security policies, modes and user token types the server accepts, and the server's
application instance certificate. Nothing here signs in, creates a session or reads a node.

The exchange: HEL / ACK, OPN (OpenSecureChannel, policy None), MSG (GetEndpoints), CLO. Binary encoding is
the OPC UA Binary of OPC 10000-6 section 5.2, little-endian throughout.
"""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass, field

NS = "http://opcfoundation.org/UA/SecurityPolicy#"
POLICY_NONE = NS + "None"

# Short name, how the session keys are agreed, and whether the policy is deprecated (OPC 10000-7).
POLICIES = {
    "None": (None, False),
    "Basic128Rsa15": ("rsa-pkcs1v15", True),
    "Basic256": ("rsa-oaep-sha1", True),
    "Basic256Sha256": ("rsa-oaep-sha1", False),
    "Aes128_Sha256_RsaOaep": ("rsa-oaep-sha1", False),
    "Aes256_Sha256_RsaPss": ("rsa-oaep-sha256", False),
    "ECC_nistP256": ("ecdh-p256", False),
    "ECC_nistP384": ("ecdh-p384", False),
    "ECC_brainpoolP256r1": ("ecdh-brainpoolp256r1", False),
    "ECC_brainpoolP384r1": ("ecdh-brainpoolp384r1", False),
    "ECC_curve25519": ("x25519", False),
    "ECC_curve448": ("x448", False),
}
MODES = {1: "None", 2: "Sign", 3: "SignAndEncrypt"}
TOKENS = {0: "Anonymous", 1: "UserName", 2: "Certificate", 3: "IssuedToken"}

_OPN_REQ, _OPN_RESP, _GETEP_REQ, _GETEP_RESP, _CLO_REQ, _FAULT = 446, 449, 428, 431, 452, 397


def short(uri: str | None) -> str:
    """'http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256' -> 'Basic256Sha256'."""
    if not uri:
        return ""
    return uri[len(NS) :] if uri.startswith(NS) else uri


class OpcUaError(ValueError):
    pass


# ---- encoding ---------------------------------------------------------------------------------------------


def _str(s: str | None) -> bytes:
    if s is None:
        return struct.pack("<i", -1)
    b = s.encode()
    return struct.pack("<i", len(b)) + b


def _request_header(handle: int) -> bytes:
    now = int((time.time() + 11644473600) * 10_000_000)  # DateTime: 100 ns ticks since 1601-01-01
    return (b"\x00\x00" + struct.pack("<qII", now, handle, 0) + _str(None)
            + struct.pack("<I", 10000) + b"\x00\x00\x00")  # fmt: skip


def _node(i: int) -> bytes:
    return b"\x01\x00" + struct.pack("<H", i)  # four-byte NodeId, namespace 0


def _frame(kind: bytes, body: bytes) -> bytes:
    return kind + b"F" + struct.pack("<I", len(body) + 8) + body


def hello(url: str) -> bytes:
    return _frame(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + _str(url))


def open_channel() -> bytes:
    asym = struct.pack("<I", 0) + _str(POLICY_NONE) + struct.pack("<ii", -1, -1)
    body = (_node(_OPN_REQ) + _request_header(1)
            + struct.pack("<IIi", 0, 0, 1) + struct.pack("<i", -1) + struct.pack("<I", 600000))  # fmt: skip
    return _frame(b"OPN", asym + struct.pack("<II", 1, 1) + body)


def get_endpoints(channel: int, token: int, url: str) -> bytes:
    body = _node(_GETEP_REQ) + _request_header(2) + _str(url) + struct.pack("<ii", -1, -1)
    return _frame(b"MSG", struct.pack("<II", channel, token) + struct.pack("<II", 2, 2) + body)


def close_channel(channel: int, token: int) -> bytes:
    body = _node(_CLO_REQ) + _request_header(3)
    return _frame(b"CLO", struct.pack("<II", channel, token) + struct.pack("<II", 3, 3) + body)


# ---- decoding ---------------------------------------------------------------------------------------------


class Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise OpcUaError("message ends early")
        b = self.d[self.i : self.i + n]
        self.i += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def bytestring(self) -> bytes | None:
        n = self.i32()
        return None if n < 0 else self.take(n)

    def string(self) -> str | None:
        b = self.bytestring()
        return None if b is None else b.decode("utf-8", "replace")

    def strings(self) -> list[str]:
        n = self.i32()
        return [self.string() or "" for _ in range(max(n, 0))]

    def node(self) -> int | str:
        enc = self.u8()
        kind = enc & 0x3F
        if kind == 0:
            v: int | str = self.u8()
        elif kind == 1:
            self.u8()
            v = self.u16()
        elif kind == 2:
            self.u16()
            v = self.u32()
        elif kind == 3:
            self.u16()
            v = self.string() or ""
        elif kind == 4:
            self.u16()
            v = self.take(16).hex()
        elif kind == 5:
            self.u16()
            v = (self.bytestring() or b"").hex()
        else:
            raise OpcUaError(f"unknown NodeId encoding {enc:#x}")
        if enc & 0x80:
            self.string()
        if enc & 0x40:
            self.u32()
        return v

    def localized(self) -> str:
        mask = self.u8()
        if mask & 1:
            self.string()
        return (self.string() or "") if mask & 2 else ""

    def diagnostic(self) -> None:
        mask = self.u8()
        for bit in (0x01, 0x02, 0x08, 0x04):
            if mask & bit:
                self.i32()
        if mask & 0x10:
            self.string()
        if mask & 0x20:
            self.u32()
        if mask & 0x40:
            self.diagnostic()

    def extension(self) -> None:
        self.node()
        enc = self.u8()
        if enc in (1, 2):
            self.bytestring()

    def response_header(self) -> int:
        self.take(8)  # timestamp
        self.u32()  # request handle
        result = self.u32()
        self.diagnostic()
        self.strings()
        self.extension()
        return result


@dataclass
class UserToken:
    type: str
    security_policy: str  # short name; "" means the endpoint's own policy

    def to_dict(self) -> dict:
        return {"type": self.type, "security_policy": self.security_policy}


@dataclass
class Endpoint:
    url: str
    security_mode: str
    security_policy: str
    security_level: int
    certificate: bytes | None = None
    user_tokens: list[UserToken] = field(default_factory=list)
    transport: str = ""

    def to_dict(self) -> dict:
        transport = self.transport.replace("http://opcfoundation.org/UA-Profile/Transport/", "")
        return {"url": self.url, "security_mode": self.security_mode, "security_policy": self.security_policy,
                "security_level": self.security_level, "user_tokens": [t.to_dict() for t in self.user_tokens],
                "transport": transport}  # fmt: skip


@dataclass
class ServerInfo:
    application_uri: str = ""
    product_uri: str = ""
    application_name: str = ""
    endpoints: list[Endpoint] = field(default_factory=list)

    def secured(self) -> list[Endpoint]:
        return [e for e in self.endpoints if e.security_mode != "None" and e.security_policy != "None"]

    def best(self) -> Endpoint | None:
        """The endpoint a careful client would pick: secured, highest security level, encrypted over signed."""
        s = self.secured()
        return max(s, key=lambda e: (e.security_level, e.security_mode == "SignAndEncrypt")) if s else None

    def key_exchange(self) -> str | None:
        b = self.best()
        return POLICIES.get(b.security_policy, (None, False))[0] if b else None

    def to_dict(self) -> dict:
        return {"application_uri": self.application_uri, "product_uri": self.product_uri,
                "application_name": self.application_name,
                "endpoints": [e.to_dict() for e in self.endpoints]}  # fmt: skip


def parse_endpoints(body: bytes) -> ServerInfo:
    """A GetEndpointsResponse, from its NodeId on."""
    r = Reader(body)
    kind = r.node()
    if kind == _FAULT:
        raise OpcUaError(f"server refused GetEndpoints: status {r.response_header():#010x}")
    if kind != _GETEP_RESP:
        raise OpcUaError(f"expected GetEndpointsResponse, got NodeId {kind}")
    status = r.response_header()
    if status & 0x80000000:
        raise OpcUaError(f"GetEndpoints failed: status {status:#010x}")
    info = ServerInfo()
    for _ in range(max(r.i32(), 0)):
        url = r.string() or ""
        app_uri, product = r.string() or "", r.string() or ""
        name = r.localized()
        r.i32()  # application type
        r.string()  # gateway server
        r.string()  # discovery profile
        r.strings()  # discovery URLs
        cert = r.bytestring()
        mode = MODES.get(r.i32(), "Invalid")
        policy = short(r.string())
        tokens = []
        for _ in range(max(r.i32(), 0)):
            r.string()  # policy id
            ttype = TOKENS.get(r.i32(), "Unknown")
            r.string()  # issued token type
            r.string()  # issuer endpoint
            tokens.append(UserToken(ttype, short(r.string())))
        transport = r.string() or ""
        level = r.u8()
        info.application_uri, info.product_uri, info.application_name = app_uri, product, name
        info.endpoints.append(Endpoint(url, mode, policy, level, cert, tokens, transport))
    return info


# ---- the exchange -----------------------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OpcUaError("connection closed by the server")
        buf += chunk
    return buf


def _recv(sock: socket.socket) -> tuple[bytes, bytes]:
    head = _recv_exact(sock, 8)
    kind, size = head[:4], struct.unpack("<I", head[4:])[0]
    if size < 8 or size > 16 * 1024 * 1024:
        raise OpcUaError(f"bad message size {size}")
    body = _recv_exact(sock, size - 8)
    if kind == b"ERRF":
        r = Reader(body)
        code = r.u32()
        raise OpcUaError(f"server error {code:#010x}: {r.string() or ''}".rstrip(": "))
    return kind, body


def probe(host: str, port: int = 4840, timeout: float = 5.0, url: str | None = None) -> ServerInfo:
    """Connect, open a None secure channel, ask for the endpoints, close. Raises OSError or OpcUaError."""
    url = url or f"opc.tcp://{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(hello(url))
        kind, _ = _recv(sock)
        if kind != b"ACKF":
            raise OpcUaError(f"expected ACK, got {kind!r}: not an OPC UA server")
        sock.sendall(open_channel())
        kind, body = _recv(sock)
        if kind != b"OPNF":
            raise OpcUaError(f"expected OPN, got {kind!r}")
        r = Reader(body)
        channel = r.u32()
        r.string()
        r.bytestring()
        r.bytestring()
        r.u32()
        r.u32()
        if r.node() != _OPN_RESP:
            raise OpcUaError("the server would not open a secure channel with the None policy")
        if r.response_header() & 0x80000000:
            raise OpcUaError("the server refused OpenSecureChannel")
        r.u32()  # server protocol version
        token_channel, token = r.u32(), r.u32()
        channel = token_channel or channel
        sock.sendall(get_endpoints(channel, token, url))
        parts: list[bytes] = []
        while True:
            kind, body = _recv(sock)
            if not kind.startswith(b"MSG"):
                raise OpcUaError(f"expected MSG, got {kind!r}")
            parts.append(body[16:])  # channel id, token id, sequence number, request id
            if kind == b"MSGF":
                break
            if kind == b"MSGA":
                raise OpcUaError("the server aborted the response")
            if len(parts) > 64:
                raise OpcUaError("too many chunks")
        try:
            sock.sendall(close_channel(channel, token))
        except OSError:
            pass
    return parse_endpoints(b"".join(parts))
