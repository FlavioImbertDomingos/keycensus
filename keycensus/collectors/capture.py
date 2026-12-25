"""Collector: the cryptography seen in recorded traffic, without sending a packet.

    - name: span-port
      type: capture
      paths: [/data/pcap, /opt/zeek/logs/current]   # pcap and pcapng files (gzip too) and Zeek logs
      depth: 4                                      # how far below each path to look
      max_packets: 20000000                         # per file; a larger capture is read up to here

The network sources ask each server what it offers. This one reads what clients and servers actually
negotiated, from two kinds of input:

* **Packet captures** (pcap, pcapng, from tcpdump, Wireshark, a SPAN port or a cloud traffic mirror). Each
  TCP connection is reassembled far enough to read its handshake: the TLS ClientHello and ServerHello, and in
  TLS 1.2 and earlier the server's certificate chain and key exchange; both SSH KEXINIT messages and the
  server's banner; the IKEv2 IKE_SA_INIT exchange on UDP 500 and 4500; and the QUIC Initial packets of
  HTTP/3, whose protection keys come from the connection ID (RFC 9001), so the ClientHello and ServerHello in
  them can be read without any secret. Detection is by content, not port.
* **Zeek logs**: `ssl.log` (version, cipher, group, server name, certificate fingerprints), `ssh.log`
  (negotiated key exchange, host key, cipher and MAC) and `x509.log` (the certificates), in Zeek's TSV or
  JSON format, rotated and gzipped files included.

One `protocol` asset per server endpoint (address and port), with counts over every session seen: versions,
cipher suites, key exchange groups, how many sessions offered TLS 1.3 and how many clients offered a
post-quantum group the server did not choose. `key_exchange` is the classical group if any session used one,
so a single classical session is enough for the finding; the groups that were negotiated are in
`extra.key_exchange.seen`. Certificates from TLS 1.2 handshakes and from `x509.log` are `certificate` assets
with the endpoints that served them. TLS 1.3 encrypts the certificate, so a TLS 1.3 server's certificate
comes only from Zeek's logs (Zeek cannot see it either) or from the `tls` source.

Client addresses are counted, never stored. Nothing is decrypted beyond QUIC Initial packets, whose keys are
public by design.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509

from ..analysis.strength import QUANTUM_HYBRID, QUANTUM_SAFE, QUANTUM_VULNERABLE, key_exchange_class
from ..model import (
    ALG_EC,
    ALG_ED448,
    ALG_ED25519,
    ALG_ML_DSA,
    ALG_RSA,
    ALG_UNKNOWN,
    KIND_CERTIFICATE,
    KIND_PROTOCOL,
    STATE_ACTIVE,
    STATE_DEACTIVATED,
    CryptoAsset,
    utcnow,
)
from . import cleartext, dnp3_wire, ike_probe, openvpn, pcap, quic_probe, ssh_probe, tls_groups
from .base import GAP_UNAVAILABLE, Collector, gap_kind
from .x509util import certificate_fields

log = logging.getLogger(__name__)

# ---------------------------------------------------------------- names
VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3",
            0xFEFF: "DTLSv1.0", 0xFEFD: "DTLSv1.2", 0xFEFC: "DTLSv1.3"}  # fmt: skip
VERSION_ORDER = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLSv1.0", "DTLSv1.2", "DTLSv1.3"]
WEAK_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "DTLSv1.0"}

CIPHERS = {
    **tls_groups.CIPHERS,
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

SIGNATURE_SCHEMES = {
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x0904: "mldsa44",
    0x0905: "mldsa65",
    0x0906: "mldsa87",
}
PQ_SIGNATURE_SCHEMES = {0x0904, 0x0905, 0x0906}

# Zeek's names for TLS versions, and for groups it does not know by name ("unknown-4588")
ZEEK_VERSIONS = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLSv10": "TLSv1", "TLSv11": "TLSv1.1", "TLSv12": "TLSv1.2",
                 "TLSv13": "TLSv1.3", "DTLSv10": "DTLSv1.0", "DTLSv12": "DTLSv1.2", "DTLSv13": "DTLSv1.3"}  # fmt: skip
ZEEK_CURVES = {"prime256v1": "secp256r1", "secp256r1": "secp256r1", "secp384r1": "secp384r1",
               "secp521r1": "secp521r1", "x25519": "x25519", "x448": "x448"}  # fmt: skip

CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz", ".cap.gz")
ZEEK_LOG = re.compile(r"^(ssl|ssh|x509|quic)(\.[^/]*)?\.log(\.gz)?$")
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
MAX_STREAM = 96 * 1024  # bytes kept per direction of a connection: more than any handshake needs


def _grease(code: int) -> bool:
    return (code & 0x0F0F) == 0x0A0A and (code >> 8) == (code & 0xFF)


def cipher_name(code: int) -> str:
    return CIPHERS.get(code, f"0x{code:04x}")


def _pq_group(name: str | None) -> bool:
    return bool(name) and key_exchange_class(name)[0] in (QUANTUM_HYBRID, QUANTUM_SAFE)


# ---------------------------------------------------------------- TLS messages
@dataclass
class ClientHello:
    versions: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    share_groups: list[str] = field(default_factory=list)
    signature_schemes: list[int] = field(default_factory=list)
    server_name: str | None = None


@dataclass
class ServerHello:
    version: str = ""
    cipher: str = ""
    group: str | None = None
    retry: bool = False


def _extensions(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    p = 0
    while p + 4 <= len(data):
        etype, elen = struct.unpack("!HH", data[p : p + 4])
        out[etype] = data[p + 4 : p + 4 + elen]
        p += 4 + elen
    return out


def parse_client_hello(body: bytes) -> ClientHello:
    legacy = struct.unpack("!H", body[:2])[0]
    p = 34
    p += 1 + body[p]  # session id
    (n,) = struct.unpack("!H", body[p : p + 2])
    p += 2 + n  # cipher suites
    p += 1 + body[p]  # compression methods
    ext = _extensions(body[p + 2 : p + 2 + struct.unpack("!H", body[p : p + 2])[0]]) if p + 2 <= len(body) else {}
    ch = ClientHello()
    if 0x002B in ext and ext[0x002B]:
        raw = ext[0x002B][1 : 1 + ext[0x002B][0]]
        codes = [struct.unpack("!H", raw[i : i + 2])[0] for i in range(0, len(raw) - 1, 2)]
        ch.versions = [VERSIONS[c] for c in codes if c in VERSIONS]
    else:
        ch.versions = [VERSIONS.get(legacy, f"0x{legacy:04x}")]
    if 0x000A in ext and len(ext[0x000A]) >= 2:
        raw = ext[0x000A][2:]
        codes = [struct.unpack("!H", raw[i : i + 2])[0] for i in range(0, len(raw) - 1, 2)]
        ch.groups = [tls_groups.group_name(c) for c in codes if not _grease(c)]
    if 0x0033 in ext and len(ext[0x0033]) >= 2:
        raw, q = ext[0x0033][2:], 0
        while q + 4 <= len(raw):
            g, klen = struct.unpack("!HH", raw[q : q + 4])
            if not _grease(g):
                ch.share_groups.append(tls_groups.group_name(g))
            q += 4 + klen
    if 0x000D in ext and len(ext[0x000D]) >= 2:
        raw = ext[0x000D][2:]
        ch.signature_schemes = [struct.unpack("!H", raw[i : i + 2])[0] for i in range(0, len(raw) - 1, 2)]
    if 0x0000 in ext and len(ext[0x0000]) >= 5 and ext[0x0000][2] == 0:
        n = struct.unpack("!H", ext[0x0000][3:5])[0]
        ch.server_name = ext[0x0000][5 : 5 + n].decode("ascii", "replace")
    return ch


def parse_server_hello(body: bytes) -> ServerHello:
    legacy = struct.unpack("!H", body[:2])[0]
    random = body[2:34]
    p = 34
    p += 1 + body[p]
    cipher = struct.unpack("!H", body[p : p + 2])[0]
    p += 3
    ext = _extensions(body[p + 2 : p + 2 + struct.unpack("!H", body[p : p + 2])[0]]) if p + 2 <= len(body) else {}
    version = legacy
    if 0x002B in ext and len(ext[0x002B]) >= 2:
        version = struct.unpack("!H", ext[0x002B][:2])[0]
    sh = ServerHello(VERSIONS.get(version, f"0x{version:04x}"), cipher_name(cipher))
    if 0x0033 in ext and len(ext[0x0033]) >= 2:
        sh.group = tls_groups.group_name(struct.unpack("!H", ext[0x0033][:2])[0])
    sh.retry = random == tls_groups.HRR_RANDOM
    return sh


def parse_certificates(body: bytes) -> list[bytes]:
    """The DER certificates in a TLS 1.2 (or earlier) Certificate message."""
    total = int.from_bytes(body[:3], "big")
    out, p = [], 3
    while p + 3 <= min(len(body), 3 + total):
        n = int.from_bytes(body[p : p + 3], "big")
        out.append(body[p + 3 : p + 3 + n])
        p += 3 + n
    return out


def parse_server_key_exchange(body: bytes, cipher: str) -> tuple[str | None, str | None]:
    """(group, signature scheme) from a TLS 1.2 ServerKeyExchange for ECDHE or DHE."""
    try:
        if "ECDHE" in cipher and body[0] == 3:
            group = tls_groups.group_name(struct.unpack("!H", body[1:3])[0])
            p = 4 + body[3]
        elif "DHE" in cipher:
            plen = struct.unpack("!H", body[:2])[0]
            group = f"ffdhe-{plen * 8}"  # the server's own DH prime; its size is what matters
            p = 2 + plen
            for _ in range(2):  # g, Ys
                p += 2 + struct.unpack("!H", body[p : p + 2])[0]
        else:
            return None, None
        scheme = struct.unpack("!H", body[p : p + 2])[0] if p + 2 <= len(body) else None
        return group, SIGNATURE_SCHEMES.get(scheme, f"0x{scheme:04x}") if scheme is not None else None
    except (IndexError, struct.error):
        return None, None


def _rsa_transport(cipher: str | None) -> str | None:
    """RSA key transport (TLS_RSA_WITH_...): the client encrypts the secret to the certificate's key."""
    return "RSA" if cipher and cipher.startswith(("TLS_RSA_WITH", "TLS_RSA_EXPORT")) else None


def handshake_messages(stream: bytes) -> tuple[list[tuple[int, bytes, bool]], bool]:
    """The handshake messages at the start of one direction of a TLS connection, each with whether it came
    after a ChangeCipherSpec, and whether the stream switched to protected records. After a ChangeCipherSpec,
    TLS 1.2 handshake records are encrypted; in TLS 1.3 it is only for middleboxes, and a ServerHello can
    still follow a HelloRetryRequest in the clear."""
    hs, pos, switched, ccs_at = b"", 0, False, None
    while pos + 5 <= len(stream):
        ctype, _ver, length = struct.unpack("!BHH", stream[pos : pos + 5])
        if ctype not in (20, 21, 22, 23) or length > 18432 or pos + 5 + length > len(stream):
            break
        if ctype == 22:
            hs += stream[pos + 5 : pos + 5 + length]
        elif ctype == 20:
            switched = True
            ccs_at = len(hs) if ccs_at is None else ccs_at
        elif ctype == 23:
            switched = True
            break
        pos += 5 + length
    msgs, p = [], 0
    while p + 4 <= len(hs):
        n = int.from_bytes(hs[p + 1 : p + 4], "big")
        if p + 4 + n > len(hs):
            break
        msgs.append((hs[p], hs[p + 4 : p + 4 + n], ccs_at is not None and p >= ccs_at))
        p += 4 + n
    return msgs, switched


def looks_like_tls(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 22 and data[1] == 3 and data[2] <= 4 and data[5] in (1, 2)


# ---------------------------------------------------------------- sessions
@dataclass
class Session:
    """What one connection (or one Zeek log line) says about a server."""

    protocol: str  # TLS | SSH | IKEv2 | QUIC | DTLS | OpenVPN | WireGuard | a plaintext protocol (HTTP, FTP …)
    server: str
    port: int
    transport: str = "tcp"
    client: str | None = None
    ts: float | None = None
    file: str = ""
    version: str | None = None
    cipher: str | None = None
    group: str | None = None
    signature: str | None = None
    server_name: str | None = None
    retry: bool = False
    client_versions: list[str] = field(default_factory=list)
    client_groups: list[str] = field(default_factory=list)
    client_pq_signatures: bool = False
    certificates: list[bytes] = field(default_factory=list)
    certificate_fps: list[str] = field(default_factory=list)
    ssh_server: ssh_probe.SshInfo | None = None
    ssh_client: ssh_probe.SshInfo | None = None
    ssh_negotiated: dict[str, str] = field(default_factory=dict)
    ike: ike_probe.Chosen | None = None
    ike_notify: dict[str, tuple[bool, bool]] = field(default_factory=dict)  # name: (client offered, server agreed)
    wrap: str | None = None  # OpenVPN control channel protection: none | tls-auth | tls-crypt | tls-crypt-v2
    cleartext: dict[str, Any] = field(default_factory=dict)  # plaintext protocols: credentials, upgraded …
    complete: bool = True


def _tls_session(cs: bytes, sc: bytes) -> Session | None:
    client_msgs, _ = handshake_messages(cs)
    server_msgs, switched = handshake_messages(sc)
    if not client_msgs and not server_msgs:
        return None
    s = Session("TLS", "", 0)
    for kind, body, _after in client_msgs:
        if kind == 1:
            try:
                ch = parse_client_hello(body)
            except (IndexError, struct.error):
                break
            s.client_versions, s.server_name = ch.versions, ch.server_name
            s.client_groups = list(dict.fromkeys(ch.groups + ch.share_groups))
            s.client_pq_signatures = any(c in PQ_SIGNATURE_SCHEMES for c in ch.signature_schemes)
            break
    hello, done = False, False
    for kind, body, after_ccs in server_msgs:
        if after_ccs and not s.retry:
            break  # TLS 1.2 Finished, encrypted: not a message we can read
        try:
            if kind == 2 and not hello:
                sh = parse_server_hello(body)
                s.version, s.cipher, s.group, s.retry = sh.version, sh.cipher, sh.group, s.retry or sh.retry
                hello = not sh.retry  # after a HelloRetryRequest, the real ServerHello follows
            elif kind == 11 and hello and s.version != "TLSv1.3":
                s.certificates = parse_certificates(body)
            elif kind == 12 and hello and s.cipher:
                s.group, s.signature = parse_server_key_exchange(body, s.cipher)
            if hello and s.group is None:
                s.group = _rsa_transport(s.cipher)
            elif kind == 14:
                done = True
        except (IndexError, struct.error):
            continue
    s.complete = hello and (s.version == "TLSv1.3" or switched or done)
    return s if s.version or s.client_versions else None


def _ssh_packets(stream: bytes) -> tuple[str, bytes | None]:
    """(banner, the first binary packet's payload) of one direction of an SSH connection."""
    banner, p = "", 0
    while p < len(stream):
        nl = stream.find(b"\n", p)
        if nl < 0:
            return banner, None
        line = stream[p:nl].rstrip(b"\r").decode("ascii", "replace")
        p = nl + 1
        if line.startswith("SSH-"):
            banner = line
            break
    if not banner or p + 5 > len(stream):
        return banner, None
    length, pad = struct.unpack("!IB", stream[p : p + 5])
    if length > 35000 or p + 4 + length > len(stream):
        return banner, None
    return banner, stream[p + 5 : p + 4 + length - pad]


def _first(client: list[str], server: list[str]) -> str | None:
    """The algorithm SSH negotiates: the client's first choice the server also offers (RFC 4253 7.1)."""
    offered = set(server)
    return next((a for a in client if a in offered), None)


def _ssh_session(cs: bytes, sc: bytes) -> Session | None:
    sbanner, spayload = _ssh_packets(sc)
    cbanner, cpayload = _ssh_packets(cs)
    if not sbanner:
        return None
    s = Session("SSH", "", 0, version=sbanner)
    try:
        s.ssh_server = ssh_probe.parse_kexinit(spayload) if spayload else None
        s.ssh_client = ssh_probe.parse_kexinit(cpayload) if cpayload else None
    except (ValueError, struct.error):
        pass
    if s.ssh_server:
        s.ssh_server.banner = sbanner
    if s.ssh_server and s.ssh_client:
        c, v = s.ssh_client, s.ssh_server
        s.ssh_negotiated = {k: x for k, x in {
            "kex": _first(c.kex, v.kex),
            "host_key": _first(c.host_key_algorithms, v.host_key_algorithms),
            "cipher": _first(c.ciphers, v.ciphers),
            "mac": _first(c.macs, v.macs),
        }.items() if x}  # fmt: skip
        s.group = s.ssh_negotiated.get("kex")
        s.cipher = s.ssh_negotiated.get("cipher")
    elif s.ssh_server:
        s.group = s.ssh_server.negotiated_kex  # what a current OpenSSH client would get
        s.complete = False
    else:
        s.complete = False
    s.client_versions = [cbanner] if cbanner else []
    s.client_groups = list(s.ssh_client.kex) if s.ssh_client else []
    return s


# ---------------------------------------------------------------- connections in a capture
@dataclass
class _Flow:
    client: tuple[str, int]
    server: tuple[str, int]
    syn_seen: bool = False
    kind: str | None = None  # tls | ssh | openvpn | a plaintext protocol | None while undecided, "" when none
    segs: dict[bool, dict[int, bytes]] = field(default_factory=lambda: {True: {}, False: {}})
    base: dict[bool, int | None] = field(default_factory=lambda: {True: None, False: None})
    size: dict[bool, int] = field(default_factory=lambda: {True: 0, False: 0})
    ts: float = 0.0
    done: bool = False
    limit: int = MAX_STREAM

    def add(self, from_client: bool, seq: int, data: bytes, syn: bool) -> None:
        if syn:
            self.base[from_client] = (seq + 1) & 0xFFFFFFFF
            return
        if not data or self.size[from_client] >= self.limit:
            return
        if self.base[from_client] is None:
            self.base[from_client] = seq
        rel = (seq - self.base[from_client]) & 0xFFFFFFFF
        if rel >= 1 << 31 or rel in self.segs[from_client]:
            return  # before the start we know, or a retransmission
        self.segs[from_client][rel] = data
        self.size[from_client] += len(data)

    def stream(self, from_client: bool) -> bytes:
        out = bytearray()
        for rel in sorted(self.segs[from_client]):
            data = self.segs[from_client][rel]
            if rel > len(out):
                break  # a gap: a segment the capture missed
            out += data[len(out) - rel :]
        return bytes(out)


def _server_side(a: tuple[str, int], b: tuple[str, int]) -> bool:
    """Without a SYN: is `b` the server? The lower port is the guess, a well-known port first."""
    return b[1] < a[1]


def read_capture(path: Path, max_packets: int) -> tuple[list[Session], dict[str, int]]:
    flows: dict[tuple, _Flow] = {}
    udp: dict[tuple, dict[str, Any]] = {}
    sessions: list[Session] = []
    stats = Counter()
    for n, pkt in enumerate(pcap.packets(path)):
        if n >= max_packets:
            stats["truncated_at"] = max_packets
            break
        stats["packets"] += 1
        if pkt.proto == pcap.TCP:
            _tcp(pkt, flows, sessions, path)
        else:
            _udp(pkt, udp, sessions, path)
    for f in flows.values():
        if not f.done and f.kind:
            _finish(f, sessions, path, final=True)
    for key, conn in udp.items():
        if key[0] == "dtls" and not conn["done"] and conn["client"] is not None:
            s = _dtls_session(conn, final=True)
            if s is not None:
                s.file = str(path)
                sessions.append(s)
        elif key[0] == "openvpn" and not conn["done"]:
            sessions.append(_openvpn_session(conn, path))
    stats["sessions"] = len(sessions)
    return sessions, dict(stats)


def _tcp(pkt: pcap.Packet, flows: dict, sessions: list, path: Path) -> None:
    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    key = (a, b) if a <= b else (b, a)
    syn = bool(pkt.flags & pcap.SYN)
    f = flows.get(key)
    if f is None:
        if syn and not pkt.flags & pcap.ACK:
            f = _Flow(client=a, server=b, syn_seen=True)
        elif syn:
            f = _Flow(client=b, server=a, syn_seen=True)
        else:
            f = _Flow(client=(a if _server_side(a, b) else b), server=(b if _server_side(a, b) else a))
        f.ts = pkt.ts
        flows[key] = f
    if f.done:
        return
    from_client = a == f.client
    if f.kind is None and pkt.payload and not syn:
        if looks_like_tls(pkt.payload):
            f.kind = "tls"
            if pkt.payload[5] == 1 and not from_client and not f.syn_seen:  # the guess was wrong: swap
                f.client, f.server, from_client = f.server, f.client, True
        elif pkt.payload.startswith(b"SSH-"):
            f.kind = "ssh"
        elif from_client and openvpn.wire_reset(pkt.payload[2:], pkt.ts) and _framed(pkt.payload):
            f.kind = "openvpn"
        elif dnp3_wire.looks_like_dnp3(pkt.payload):
            f.kind, f.limit = "DNP3", 4 * cleartext.LIMIT
        elif kind := cleartext.kind(pkt.payload, from_client, f.server[1]):
            f.kind, f.limit = kind, cleartext.LIMIT
        else:
            f.kind = ""
            f.segs = {True: {}, False: {}}
    if f.kind == "":
        return
    f.add(from_client, pkt.seq, pkt.payload, syn)
    if f.kind in ("tls", "ssh") and pkt.payload and not from_client:
        _finish(f, sessions, path, final=False)
    if pkt.flags & (pcap.FIN | pcap.RST) and f.kind and not f.done:
        _finish(f, sessions, path, final=True)


def _framed(data: bytes) -> bool:
    """OpenVPN over TCP: each packet behind a two-byte length."""
    return len(data) >= 16 and int.from_bytes(data[:2], "big") <= len(data) - 2


def _finish(f: _Flow, sessions: list, path: Path, final: bool) -> None:
    cs, sc = f.stream(True), f.stream(False)
    if f.kind == "openvpn":
        s = _openvpn_tcp(cs, sc, f.ts, path)
    elif f.kind not in ("tls", "ssh"):
        got = ("DNP3", facts) if f.kind == "DNP3" and (facts := dnp3_wire.session(cs, sc)) is not None else None
        got = got or (cleartext.classify(f.kind, cs, sc) if f.kind != "DNP3" else None)
        s = Session(got[0], "", 0, cleartext=got[1]) if got else None
    else:
        s = _tls_session(cs, sc) if f.kind == "tls" else _ssh_session(cs, sc)
    if s is None or (not s.complete and not final):
        if final:
            f.done, f.segs = True, {True: {}, False: {}}
        return
    s.server, s.port, s.client, s.ts, s.file = f.server[0], f.server[1], f.client[0], f.ts, str(path)
    sessions.append(s)
    f.done, f.segs = True, {True: {}, False: {}}


def _udp(pkt: pcap.Packet, state: dict, sessions: list, path: Path) -> None:
    data = pkt.payload
    if (
        ("openvpn", (pkt.src, pkt.sport), (pkt.dst, pkt.dport)) in state
        or ("openvpn", (pkt.dst, pkt.dport), (pkt.src, pkt.sport)) in state
        or openvpn.wire_reset(data, pkt.ts)
    ):
        _openvpn(pkt, data, state)
        return
    if len(data) in (148, 92) and data[0] in (1, 2) and data[1:4] == b"\0\0\0":
        _wireguard(pkt, data, state, sessions, path)
        return
    if 161 in (pkt.sport, pkt.dport) or 162 in (pkt.sport, pkt.dport):
        _snmp(pkt, data, sessions, path)
        return
    if 500 in (pkt.sport, pkt.dport) or 4500 in (pkt.sport, pkt.dport):
        if 4500 in (pkt.sport, pkt.dport):
            if data[:4] != b"\x00\x00\x00\x00":
                return  # ESP in UDP, not IKE
            data = data[4:]
        _ike(pkt, data, state, sessions, path)
        return
    if len(data) >= 13 and data[0] in (21, 22) and data[1] == 0xFE and data[2] in (0xFF, 0xFD, 0xFC):
        _dtls(pkt, data, state, sessions, path)
        return
    if len(data) >= 1200 or (data and data[0] & 0xC0 == 0xC0):
        _quic(pkt, data, state, sessions, path)


# ---------------------------------------------------------------- VPN tunnels and plaintext protocols over UDP
def _openvpn(pkt: pcap.Packet, data: bytes, state: dict) -> None:
    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    conn = state.get(("openvpn", a, b)) or state.get(("openvpn", b, a))
    if conn is None:
        wrap = openvpn.wire_reset(data, pkt.ts)
        if wrap is None:
            return
        conn = {"client": a, "server": b, "wrap": wrap, "ts": pkt.ts, "done": False, "transport": "udp",
                "control": {a: {}, b: {}}}  # fmt: skip
        state[("openvpn", a, b)] = conn
    got = openvpn.control_payload(data, *conn["wrap"])
    if got and sum(len(v) for v in conn["control"][a].values()) < MAX_STREAM:
        conn["control"][a].setdefault(got[0], got[1])


def _openvpn_session(conn: dict, path: Path) -> Session:
    """One OpenVPN connection: its control channel protection, and the TLS handshake when it is readable."""
    cs, sc = (b"".join(c[k] for k in sorted(c)) for c in (conn["control"][conn["client"]],
                                                           conn["control"][conn["server"]]))  # fmt: skip
    s = (_tls_session(cs, sc) if cs or sc else None) or Session("OpenVPN", "", 0)
    s.protocol, s.wrap, s.transport = "OpenVPN", conn["wrap"][0], conn["transport"]
    s.server, s.port = conn["server"]
    s.client, s.ts, s.file = conn["client"][0], conn["ts"], str(path)
    conn["done"] = True
    return s


def _openvpn_tcp(cs: bytes, sc: bytes, ts: float, path: Path) -> Session | None:
    def packets(stream: bytes) -> list[bytes]:
        out, at = [], 0
        while at + 2 <= len(stream):
            n = int.from_bytes(stream[at : at + 2], "big")
            if at + 2 + n > len(stream):
                break
            out.append(stream[at + 2 : at + 2 + n])
            at += 2 + n
        return out

    cp, sp = packets(cs), packets(sc)
    wrap = openvpn.wire_reset(cp[0], ts) if cp else None
    if not wrap:
        return None
    control: dict[bool, dict[int, bytes]] = {True: {}, False: {}}
    for side, pkts in ((True, cp), (False, sp)):
        for p in pkts:
            got = openvpn.control_payload(p, *wrap)
            if got:
                control[side].setdefault(got[0], got[1])
    conn = {"client": ("c", 0), "server": ("", 0), "wrap": wrap, "ts": ts, "transport": "tcp",
            "control": {("c", 0): control[True], ("", 0): control[False]}}  # fmt: skip
    return _openvpn_session(conn, path)


def _wireguard(pkt: pcap.Packet, data: bytes, state: dict, sessions: list, path: Path) -> None:
    """A WireGuard handshake: an initiation (type 1, 148 bytes), then a response (type 2, 92 bytes) that names
    the initiator's sender index. The responder is the endpoint recorded."""
    if data[0] == 1:
        state[("wg", data[4:8], (pkt.src, pkt.sport))] = pkt.ts
        return
    ts = state.pop(("wg", data[8:12], (pkt.dst, pkt.dport)), None)
    if ts is None:
        return
    sessions.append(Session("WireGuard", pkt.src, pkt.sport, transport="udp", client=pkt.dst, ts=ts,
                            file=str(path), group="x25519"))  # fmt: skip


def _snmp(pkt: pcap.Packet, data: bytes, sessions: list, path: Path) -> None:
    version = cleartext.snmp_version(data)
    if version is None:
        return
    to_agent = pkt.dport in (161, 162)  # a request to an agent, or a trap to a manager
    server, port, client = (pkt.dst, pkt.dport, pkt.src) if to_agent else (pkt.src, pkt.sport, pkt.dst)
    if not to_agent:
        return  # the request already counted this exchange
    sessions.append(Session("SNMP", server, port, transport="udp", client=client, ts=pkt.ts, file=str(path),
                            version=version, cleartext={"credentials": True}))  # fmt: skip


def _dtls_client_hello(body: bytes) -> ClientHello:
    """A DTLS ClientHello is a TLS one with a cookie after the session id."""
    sid = body[34]
    cookie = body[35 + sid]
    return parse_client_hello(body[: 35 + sid] + body[35 + sid + 1 + cookie :])


def _dtls(pkt: pcap.Packet, data: bytes, state: dict, sessions: list, path: Path) -> None:
    from .dtls_probe import Flight  # noqa: PLC0415 - the probe's reassembly of handshake fragments

    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    conn = state.get(("dtls", a, b)) or state.get(("dtls", b, a))
    if conn is None:
        conn = {"client": None, "flights": {a: Flight(), b: Flight()}, "ts": pkt.ts, "done": False, "ends": (a, b)}
        state[("dtls", a, b)] = conn
    if conn["done"]:
        return
    conn["flights"][a].add(data)
    if conn["client"] is None:
        if any(m[0] == 1 for m in conn["flights"][a].parts.values()):  # it sent a ClientHello
            conn["client"] = a
        else:
            return
    if a == conn["client"]:
        return
    s = _dtls_session(conn, final=False)
    if s is not None:
        s.file = str(path)
        sessions.append(s)
        conn["done"] = True


def _dtls_session(conn: dict, final: bool) -> Session | None:
    client = conn["client"]
    server = next(e for e in conn["ends"] if e != client)
    sflight = conn["flights"][server]
    msgs = sflight.messages()
    hello = None
    for kind, body in msgs:  # after a HelloVerifyRequest or a HelloRetryRequest, the real ServerHello follows
        if kind == 2:
            try:
                sh = parse_server_hello(body)
            except (IndexError, struct.error):
                continue
            if not sh.retry:
                hello = sh
    if hello is None:
        return None
    done = hello.version == "DTLSv1.3" or any(k == 14 for k, _ in msgs) or sflight.encrypted
    if not done and not final:
        return None
    s = Session("DTLS", server[0], server[1], transport="udp", client=client[0], ts=conn["ts"],
                version=hello.version, cipher=hello.cipher, group=hello.group, complete=done)  # fmt: skip
    for kind, body in msgs:
        try:
            if kind == 11 and hello.version != "DTLSv1.3":
                s.certificates = parse_certificates(body)
            elif kind == 12:
                s.group, s.signature = parse_server_key_exchange(body, hello.cipher)
        except (IndexError, struct.error):
            continue
    if s.group is None:
        s.group = _rsa_transport(hello.cipher)
    for kind, body in conn["flights"][client].messages():
        if kind == 1:
            try:
                ch = _dtls_client_hello(body)
            except (IndexError, struct.error):
                break
            s.client_versions, s.server_name = ch.versions, ch.server_name
            s.client_groups = list(dict.fromkeys(ch.groups + ch.share_groups))
            s.client_pq_signatures = any(c in PQ_SIGNATURE_SCHEMES for c in ch.signature_schemes)
            break
    return s


def _ike(pkt: pcap.Packet, msg: bytes, state: dict, sessions: list, path: Path) -> None:
    if len(msg) < 28 or msg[17] >> 4 != 2 or msg[18] != ike_probe.IKE_SA_INIT:
        return
    spi = msg[:8]
    if not msg[19] & ike_probe.FLAG_RESPONSE:
        state.setdefault(("ike", spi), {"client": pkt.src, "server": (pkt.dst, pkt.dport), "ts": pkt.ts,
                                        "notify": ike_probe.notify_types(msg)})  # fmt: skip
        return
    req = state.pop(("ike", spi), None)
    try:
        ans = ike_probe.parse(spi, msg)
    except (ike_probe.IkeError, struct.error, IndexError):
        return
    if ans.proposal is None:
        return  # a cookie or INVALID_KE_PAYLOAD answer: the initiator tries again
    chosen = ike_probe.chosen_from(ans.proposal)
    server = req["server"] if req else (pkt.src, pkt.sport)
    s = Session("IKEv2", server[0], server[1], transport="udp", client=req["client"] if req else pkt.dst,
                ts=req["ts"] if req else pkt.ts, file=str(path), version="2", group=chosen.key_exchange,
                cipher=" ".join(n for n in chosen.names if n not in (chosen.group, *chosen.additional)) or None,
                ike=chosen)  # fmt: skip
    if req:
        offered, answered = req.get("notify") or set(), set(ans.notify)
        s.ike_notify = {name: (code in offered, code in answered) for name, code in
                        (("fragmentation", ike_probe.FRAGMENTATION_SUPPORTED),
                         ("intermediate", ike_probe.INTERMEDIATE_SUPPORTED))}  # fmt: skip
    sessions.append(s)


def _quic(pkt: pcap.Packet, data: bytes, state: dict, sessions: list, path: Path) -> None:
    if not data or not data[0] & 0x80 or len(data) < 7:
        return
    version = struct.unpack("!I", data[1:5])[0]
    if version != 1 or (data[0] >> 4) & 0x03 != 0:
        return  # QUIC v1 Initial packets only
    dcid = data[6 : 6 + data[5]]
    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    conn = state.get(("quic", a, b)) or state.get(("quic", b, a))
    if conn is None:
        conn = {"client": a, "server": b, "dcid": dcid, "ch": {}, "sh": {}, "ts": pkt.ts, "done": False}
        state[("quic", a, b)] = conn
    if conn["done"]:
        return
    from_client = a == conn["client"]
    if from_client:
        if not conn["sh"]:
            conn["dcid"] = dcid  # after a Retry the client's next Initial carries a new connection ID
        keys = quic_probe.initial_keys(dcid, "client")
    else:
        keys = quic_probe.initial_keys(conn["dcid"], "server")
    try:
        packets = quic_probe.split_datagram(data, keys)
    except (IndexError, ValueError, struct.error):
        return
    for p in packets:
        if p.kind != "initial" or not p.payload:
            continue
        crypto, _close = quic_probe.frames(p.payload)
        for off, chunk in crypto:
            conn["ch" if from_client else "sh"][off] = chunk
    sh = _contiguous(conn["sh"])
    if len(sh) >= 4 and len(sh) >= 4 + int.from_bytes(sh[1:4], "big") and sh[0] == 2:
        hello = parse_server_hello(sh[4 : 4 + int.from_bytes(sh[1:4], "big")])
        s = Session("QUIC", conn["server"][0], conn["server"][1], transport="udp", client=conn["client"][0],
                    ts=conn["ts"], file=str(path), version=hello.version, cipher=hello.cipher,
                    group=hello.group)  # fmt: skip
        ch = _contiguous(conn["ch"])
        if len(ch) >= 4 and ch[0] == 1:
            try:
                c = parse_client_hello(ch[4 : 4 + int.from_bytes(ch[1:4], "big")])
                s.client_versions, s.server_name = c.versions, c.server_name
                s.client_groups = list(dict.fromkeys(c.groups + c.share_groups))
            except (IndexError, struct.error):
                pass
        sessions.append(s)
        conn["done"] = True


def _contiguous(stream: dict[int, bytes]) -> bytes:
    out = b""
    while len(out) in stream:
        out += stream[len(out)]
    return out


# ---------------------------------------------------------------- Zeek logs
def zeek_rows(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """(log name, rows) from a Zeek log in TSV or JSON form."""
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    text = raw.decode("utf-8", "replace")
    m = ZEEK_LOG.match(path.name)
    name = m.group(1) if m else ""
    rows: list[dict[str, Any]] = []
    if text.lstrip().startswith("{"):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                rows.append(json.loads(line))
        return name, rows
    sep, set_sep, unset, empty, fields = "\t", ",", "-", "(empty)", None
    for line in text.splitlines():
        if line.startswith("#"):
            head, _, rest = line[1:].partition(sep if not line.startswith("#separator") else " ")
            if head == "separator":
                sep = rest.encode().decode("unicode_escape")
            elif head == "set_separator":
                set_sep = rest
            elif head == "unset_field":
                unset = rest
            elif head == "empty_field":
                empty = rest
            elif head == "fields":
                fields = rest.split(sep)
            elif head == "path":
                name = rest.strip() or name
            continue
        if not fields or not line:
            continue
        values = next(csv.reader(io.StringIO(line), delimiter=sep, quoting=csv.QUOTE_NONE))
        row: dict[str, Any] = {}
        for k, v in zip(fields, values, strict=False):
            if v == unset:
                continue
            row[k] = [] if v == empty else (v.split(set_sep) if k in _SET_FIELDS else v)
        rows.append(row)
    if not fields and not rows:
        raise ValueError("not a Zeek log: no #fields line")
    return name, rows


_SET_FIELDS = {"cert_chain_fps", "cert_chain_fuids", "client_cert_chain_fps", "san.dns", "san.ip", "san.email",
               "san.uri"}  # fmt: skip


def _list(v: Any) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else [x for x in str(v).split(",") if x]


def _zeek_group(curve: str | None) -> str | None:
    if not curve:
        return None
    m = re.match(r"unknown-(\d+)$", curve)
    if m:
        return tls_groups.group_name(int(m.group(1)))
    code = tls_groups.BY_NAME.get(curve.lower())
    return tls_groups.group_name(code) if code is not None else ZEEK_CURVES.get(curve, curve)


def zeek_sessions(name: str, rows: list[dict], path: Path, quic_uids: set[str] | frozenset = frozenset()
                  ) -> list[Session]:  # fmt: skip
    """Sessions from ssl.log and ssh.log rows. `quic_uids` are the connections quic.log lists: Zeek writes
    the TLS handshake inside QUIC to ssl.log too, and only quic.log says it was HTTP/3."""
    out: list[Session] = []
    for r in rows:
        try:
            server, port = r["id.resp_h"], int(r["id.resp_p"])
        except (KeyError, ValueError):
            continue
        when = _zeek_time(r.get("ts"))
        ts = when.timestamp() if when else None
        if name == "ssl":
            version = r.get("version")
            if not version:
                continue  # no ServerHello seen
            is_quic = r.get("uid") in quic_uids
            is_dtls = str(version).startswith("DTLS")
            proto = "QUIC" if is_quic else "DTLS" if is_dtls else "TLS"
            s = Session(proto, server, port, transport="udp" if is_quic or is_dtls else "tcp",
                        client=r.get("id.orig_h"), ts=ts, file=str(path),
                        version=ZEEK_VERSIONS.get(version, version), cipher=r.get("cipher"),
                        group=_zeek_group(r.get("curve")) or _rsa_transport(r.get("cipher")),
                        server_name=r.get("server_name"),
                        certificate_fps=_list(r.get("cert_chain_fps")) or _list(r.get("cert_chain_fuids")))  # fmt: skip
            out.append(s)
        elif name == "ssh":
            banner = r.get("server")
            if not banner:
                continue
            neg = {k: r[f] for k, f in (("kex", "kex_alg"), ("host_key", "host_key_alg"), ("cipher", "cipher_alg"),
                                        ("mac", "mac_alg")) if r.get(f)}  # fmt: skip
            s = Session("SSH", server, port, client=r.get("id.orig_h"), ts=ts, file=str(path), version=banner,
                        group=neg.get("kex"), cipher=neg.get("cipher"), ssh_negotiated=neg,
                        client_versions=[r["client"]] if r.get("client") else [])  # fmt: skip
            out.append(s)
    return out


_ZEEK_KEY = {"rsa": ALG_RSA, "ecdsa": ALG_EC, "ed25519": ALG_ED25519, "ed448": ALG_ED448, "dsa": "DSA"}
_ZEEK_CURVE = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
_HASH_IN_SIG = (("sha512", "SHA512"), ("sha384", "SHA384"), ("sha256", "SHA256"), ("sha224", "SHA224"),
                ("sha1", "SHA1"), ("md5", "MD5"))  # fmt: skip


def _zeek_time(v: Any) -> datetime | None:
    try:
        return datetime.fromtimestamp(float(v), UTC)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        except ValueError:
            return None


def zeek_certificate(r: dict) -> dict[str, Any] | None:
    """CryptoAsset fields for one row of x509.log."""
    fp = str(r.get("fingerprint") or "").lower()
    if not fp and not r.get("id"):
        return None
    key = str(r.get("certificate.key_type", "")).lower()
    key_alg = str(r.get("certificate.key_alg", "")).lower().replace("-", "")
    alg = _ZEEK_KEY.get(key) or (ALG_ML_DSA if "mldsa" in key_alg else ALG_UNKNOWN)
    sig = str(r.get("certificate.sig_alg", "")) or None
    sig_hash = next((h for k, h in _HASH_IN_SIG if sig and k in sig.lower()), None)
    expires = _zeek_time(r.get("certificate.not_valid_after"))
    subject, issuer = r.get("certificate.subject"), r.get("certificate.issuer")
    cn = re.search(r"(?:^|,)CN=([^,]+)", subject or "")
    size = r.get("certificate.key_length")
    return {
        "kind": KIND_CERTIFICATE,
        "name": cn.group(1) if cn else (subject or "certificate"),
        "algorithm": alg,
        "key_size": int(size) if str(size or "").isdigit() else None,
        "curve": _ZEEK_CURVE.get(str(r.get("certificate.curve")), r.get("certificate.curve")),
        "key_type": "public-key",
        "purposes": ["verify"],
        "created": _zeek_time(r.get("certificate.not_valid_before")),
        "expires": expires,
        "state": STATE_ACTIVE if expires is None or expires > utcnow() else STATE_DEACTIVATED,
        "subject": subject,
        "issuer": issuer,
        "signature_algorithm": sig,
        "signature_hash": sig_hash,
        "self_signed": bool(subject) and subject == issuer,
        "fingerprint_sha256": fp if len(fp) == 64 else None,
        "extra": {"serial": str(r.get("certificate.serial", "")).lower() or None, "sans": _list(r.get("san.dns")),
                  "is_ca": str(r.get("basic_constraints.ca", "")).upper() in ("T", "TRUE"),
                  "zeek_key": fp or str(r["id"]), **({"zeek_file_id": r["id"]} if r.get("id") else {})},
    }  # fmt: skip


# ---------------------------------------------------------------- the collector
def find_inputs(root: Path, depth: int) -> list[Path]:
    if root.is_file():
        return [root]
    out: list[Path] = []

    def walk(d: Path, left: int) -> None:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        for e in entries:
            if e.is_dir():
                if left > 0 and e.name not in SKIP_DIRS:
                    walk(e, left - 1)
            elif e.name.lower().endswith(CAPTURE_SUFFIXES) or ZEEK_LOG.match(e.name):
                out.append(e)

    walk(root, depth)
    return out


def _worst(groups: Counter) -> str | None:
    """The group to report: a classical one if any session used one (the most used of those), else the most
    used group."""
    classical = [g for g, _ in groups.most_common() if key_exchange_class(g)[0] == QUANTUM_VULNERABLE]
    return classical[0] if classical else (groups.most_common(1)[0][0] if groups else None)


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).isoformat() if ts else None


class CaptureCollector(Collector):
    type_name = "capture"

    def collect(self) -> list[CryptoAsset]:
        paths = [Path(str(p)).expanduser() for p in self.opt.get("paths") or []]
        if not paths:
            raise ValueError("capture collector needs 'paths'")
        depth = int(self.opt.get("depth", 4))
        max_packets = int(self.opt.get("max_packets", 20_000_000))
        inputs: list[Path] = []
        missing: list[Path] = []
        for root in paths:
            if not root.exists():
                missing.append(root)
                continue
            inputs += find_inputs(root, depth)
        self.coverage.expect("files", len(inputs) + len(missing))
        for root in missing:
            self.coverage.gap("files", str(root), "no such path", GAP_UNAVAILABLE)
        sessions: list[Session] = []
        certs: dict[str, dict[str, Any]] = {}
        logs: list[tuple[str, list[dict], Path]] = []
        self.read: dict[str, dict] = {}
        for f in inputs:
            try:
                if ZEEK_LOG.match(f.name):
                    name, rows = zeek_rows(f)
                    logs.append((name, rows, f))
                    self.read[str(f)] = {"zeek": name, "rows": len(rows)}
                else:
                    found, stats = read_capture(f, max_packets)
                    sessions += found
                    self.read[str(f)] = stats
                    if stats.get("truncated_at"):
                        log.warning("[%s] %s: read the first %d packets only (max_packets)", self.name, f,
                                    max_packets)  # fmt: skip
                self.coverage.ok("files")
            except (OSError, ValueError, EOFError, json.JSONDecodeError, struct.error, IndexError) as exc:
                log.warning("[%s] %s: %s", self.name, f, exc)
                self.coverage.gap("files", str(f), exc, gap_kind(exc))
        quic_uids = {r.get("uid") for name, rows, _ in logs if name == "quic" for r in rows if r.get("uid")}
        for name, rows, f in logs:
            if name == "x509":
                for r in rows:
                    c = zeek_certificate(r)
                    if c:
                        certs.setdefault(c["extra"]["zeek_key"], {"fields": c, "served": set()})
            elif name in ("ssl", "ssh"):
                sessions += zeek_sessions(name, rows, f, quic_uids)
        return self._assets(sessions, certs)

    # ------------------------------------------------------------ assets
    def _assets(self, sessions: list[Session], zeek_certs: dict[str, dict]) -> list[CryptoAsset]:
        by_ep: dict[tuple[str, str, int, str], list[Session]] = {}
        for s in sessions:
            by_ep.setdefault((s.protocol, s.server, s.port, s.transport), []).append(s)
        tcp_kex = {(h, p): _worst(Counter(x.group for x in ss if x.group))
                   for (proto, h, p, _t), ss in by_ep.items() if proto == "TLS"}  # fmt: skip
        out: list[CryptoAsset] = []
        wire_certs: dict[bytes, dict[str, Any]] = {}
        by_fuid = {c["fields"]["extra"]["zeek_file_id"]: c for c in zeek_certs.values()
                   if c["fields"]["extra"].get("zeek_file_id")}  # fmt: skip
        for (proto, host, port, transport), ss in sorted(by_ep.items()):
            ep = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            where = ep + ("/udp" if transport == "udp" else "")
            out.append(self._endpoint(proto, ep, where, ss, tcp_kex.get((host, port))))
            for s in ss:
                for n, der in enumerate(s.certificates):
                    wire_certs.setdefault(der, {"served": set(), "position": n})["served"].add(where)
                for fp in s.certificate_fps:
                    hit = zeek_certs.get(fp.lower()) or by_fuid.get(fp)
                    if hit:
                        hit["served"].add(where)
        for der, info in wire_certs.items():
            try:
                fields = certificate_fields(x509.load_der_x509_certificate(der))
            except ValueError:
                continue
            served = sorted(info["served"])
            fields["extra"].update({"served_by": served, "chain_position": info["position"], "seen_in": "capture"})
            out.append(self.asset(native_id=f"capture#{fields['fingerprint_sha256'][:16]}", location=served[0],
                                  hardware_backed=None, **fields))  # fmt: skip
        wire_fps = {a.fingerprint_sha256 for a in out if a.kind == KIND_CERTIFICATE}
        for fp, info in zeek_certs.items():
            fields = info["fields"]
            if fields.get("fingerprint_sha256") in wire_fps:
                continue
            served = sorted(info["served"])
            fields["extra"].update({"served_by": served, "seen_in": "zeek"})
            out.append(self.asset(native_id=f"zeek#{fp[:16]}", location=served[0] if served else "x509.log",
                                  hardware_backed=None, **fields))  # fmt: skip
        return out

    def _dnp3(self, ss: list[Session], info: dict, capture: dict, common: dict) -> CryptoAsset:
        """A DNP3 outstation: how many sessions Secure Authentication protected, and with which algorithms."""
        authed = [s for s in ss if s.cleartext.get("authenticated")]
        plain = [s for s in ss if not s.cleartext.get("authenticated")]
        for k in ("versions", "cipher_suites", "key_exchange", "server_names", "incomplete_handshakes",
                  "hello_retry_requests"):  # fmt: skip
            capture.pop(k, None)

        def union(key: str) -> list[int]:
            return sorted({v for s in authed for v in s.cleartext.get(key) or ()})

        info["dnp3"] = {
            "secure_authentication": "SAv5" if authed else None,
            "sessions_authenticated": len(authed),
            "sessions_unauthenticated": len(plain),
            "mac_algorithms": [dnp3_wire.MAC_ALGORITHMS.get(c, f"code {c}") for c in union("mac")],
            "key_wrap": [dnp3_wire.KEY_WRAP.get(c, f"code {c}") for c in union("key_wrap")],
            "update_key_change_methods": [
                dnp3_wire.KEY_CHANGE_METHODS.get(c, f"code {c}") for c in union("key_change")
            ],
            "weak": [dnp3_wire.MAC_ALGORITHMS[c] for c in union("mac") if c in dnp3_wire.WEAK_MACS]
            + [dnp3_wire.KEY_CHANGE_METHODS[c] for c in union("key_change") if c in dnp3_wire.WEAK_KEY_CHANGE],
            "aggressive_mode": any(s.cleartext.get("aggressive_mode") for s in authed),
        }
        if plain:
            info["cleartext"] = {
                "sessions_in_clear": len(plain),
                "sessions_with_credentials": 0,
                "sessions_upgraded_to_tls": 0,
                "sessions_with_writes": sum(1 for s in plain if s.cleartext.get("writes")),
            }
        return self.asset(protocol="DNP3", protocol_version="SAv5" if authed else None, extra=info, **common)

    def _endpoint(self, proto: str, ep: str, where: str, ss: list[Session], tcp_kex: str | None) -> CryptoAsset:
        versions = Counter(s.version for s in ss if s.version)
        ciphers = Counter(s.cipher for s in ss if s.cipher)
        groups = Counter(s.group for s in ss if s.group)
        kex = _worst(groups)
        pq_seen = [g for g in groups if _pq_group(g)]
        clients = {s.client for s in ss if s.client}
        hellos = [s for s in ss if s.client_versions]
        pq_offered = [s for s in hellos if any(_pq_group(g) for g in s.client_groups)]
        declined = [s for s in pq_offered if not _pq_group(s.group)]
        times = [s.ts for s in ss if s.ts]
        files = sorted({Path(s.file).name for s in ss})
        capture = {
            "sessions": len(ss),
            "clients": len(clients),
            "first_seen": _iso(min(times)) if times else None,
            "last_seen": _iso(max(times)) if times else None,
            "versions": dict(versions.most_common()),
            "cipher_suites": dict(ciphers.most_common()),
            "key_exchange": dict(groups.most_common()),
            "server_names": sorted({s.server_name for s in ss if s.server_name})[:20],
            "files": files[:20],
            "incomplete_handshakes": sum(1 for s in ss if not s.complete),
            "hello_retry_requests": sum(1 for s in ss if s.retry),
        }
        if hellos:
            capture["client_hellos"] = len(hellos)
            capture["clients_offering_pq_key_exchange"] = len(pq_offered)
            capture["pq_offered_but_not_chosen"] = len(declined)
            if proto in ("TLS", "QUIC"):
                capture["clients_offering_pq_signatures"] = sum(1 for s in hellos if s.client_pq_signatures)
        sigs = Counter(s.signature for s in ss if s.signature)
        if sigs:
            capture["server_signatures"] = dict(sigs.most_common())
        info: dict[str, Any] = {"capture": capture, "observed": "passive"}
        app = (
            {802: "Modbus/TCP Security", 19999: "DNP3 over TLS (IEC 62351-3)"}.get(ss[0].port)
            if proto == "TLS"
            else None
        )
        if app:
            info["application"] = app
        if kex:
            info["key_exchange"] = {"negotiated": kex, "pq_supported": pq_seen, "probe": "passive",
                                    "seen": dict(groups.most_common())}  # fmt: skip
        version = (
            max(versions, key=lambda v: VERSION_ORDER.index(v) if v in VERSION_ORDER else -1) if versions else None
        )
        named_by_where = ("QUIC", "IKEv2", "DTLS", "OpenVPN", "WireGuard", "SNMP")
        common = dict(kind=KIND_PROTOCOL, name=where if proto in named_by_where else ep, native_id=where,
                      state=STATE_ACTIVE, location=where, key_exchange=kex)  # fmt: skip
        if proto == "WireGuard":
            capture["handshakes"] = capture.pop("sessions")
            capture["peers"] = capture.pop("clients")
            for k in ("versions", "cipher_suites", "key_exchange", "server_names", "incomplete_handshakes",
                      "hello_retry_requests"):  # fmt: skip
                capture.pop(k, None)
            info["transport"] = "udp"
            info["note"] = ("WireGuard handshakes seen on the wire. Whether the peers also use a PresharedKey is "
                            "not visible in traffic: check the configuration files.")  # fmt: skip
            return self.asset(protocol="WireGuard", protocol_version="1", cipher_suites=["ChaCha20-Poly1305"],
                              extra=info, **common)  # fmt: skip
        if proto == "OpenVPN":
            wraps = Counter(s.wrap or "none" for s in ss)
            hidden = sum(n for w, n in wraps.items() if w in ("tls-crypt", "tls-crypt-v2"))
            info["transport"] = ss[0].transport
            info["openvpn"] = {
                "control_channel": dict(wraps.most_common()),
                "weak_settings": [f"{v} negotiated" for v in sorted(versions) if v in WEAK_VERSIONS],
            }
            if hidden:
                info["note"] = (f"{hidden} of {len(ss)} sessions wrap the control channel with tls-crypt or "
                                "tls-crypt-v2, which hides their TLS handshake: read the key exchange from the "
                                "configuration (the files source) instead.")  # fmt: skip
            return self.asset(protocol="OpenVPN", protocol_version="2", cipher_suites=sorted(ciphers), extra=info,
                              **common)  # fmt: skip
        if proto == "DNP3":
            return self._dnp3(ss, info, capture, common)
        if ss[0].cleartext or proto in ("HTTP", "FTP", "SMTP", "Telnet", "LDAP", "SNMP", "Modbus/TCP"):
            facts = Counter(k for s in ss for k, v in s.cleartext.items() if v is True)
            upgraded = facts["upgraded"]
            exempt = sum(1 for s in ss if not s.cleartext.get("credentials")
                         and (s.cleartext.get("redirect_to_https") or s.cleartext.get("pki")))  # fmt: skip
            info["cleartext"] = {
                "sessions_in_clear": len(ss) - upgraded - exempt,
                "sessions_with_credentials": facts["credentials"],
                "sessions_upgraded_to_tls": upgraded,
            }
            for key, label in (("redirect_to_https", "redirects_to_https"), ("pki", "pki_downloads"),
                               ("mail_in_clear", "mail_in_clear"), ("writes", "sessions_with_writes")):  # fmt: skip
                if facts[key]:
                    info["cleartext"][label] = facts[key]
            for k in ("cipher_suites", "key_exchange", "server_names", "incomplete_handshakes", "hello_retry_requests"):
                capture.pop(k, None)
            if proto == "SNMP":
                info["transport"] = "udp"
            return self.asset(protocol=proto, protocol_version=version, extra=info, **common)
        if proto in ("TLS", "DTLS"):
            v13 = "DTLSv1.3" if proto == "DTLS" else "TLSv1.3"
            info["client_offered_tls13"] = any(v13 in s.client_versions for s in hellos) or (
                not hellos and v13 in versions
            )
            if proto == "DTLS":
                info["transport"] = "udp"
            return self.asset(protocol=proto, protocol_version=version, cipher_suites=sorted(ciphers),
                              weak_versions_accepted=sorted(v for v in versions if v in WEAK_VERSIONS),
                              extra=info, **common)  # fmt: skip
        if proto == "QUIC":
            info["transport"] = "udp"
            info["tcp_endpoint"] = ep if tcp_kex else None
            info["tcp_key_exchange"] = tcp_kex
            return self.asset(protocol="QUIC", protocol_version=version, cipher_suites=sorted(ciphers), extra=info,
                              **common)  # fmt: skip
        if proto == "SSH":
            server = next((s.ssh_server for s in ss if s.ssh_server), None)
            neg = Counter(f"{k}:{v}" for s in ss for k, v in s.ssh_negotiated.items())
            if server:
                info["ssh"] = server.to_dict()
                info["weak_algorithms"] = server.weak
                info["host_key"] = {"pq_offered": server.pq_host_keys,
                                    "experimental": [a for a in server.pq_host_keys
                                                     if a in ssh_probe.PQ_HOST_KEY_EXPERIMENTAL]}  # fmt: skip
            else:
                used = {v for k, v in (x.split(":", 1) for x in neg)}
                info["weak_algorithms"] = sorted(a for a in used if ssh_probe.is_weak(a))
            info["ssh_negotiated"] = dict(neg.most_common())
            banner = versions.most_common(1)[0][0] if versions else ""
            ver = banner.split("-", 2)[1] if banner.count("-") >= 2 else None
            info["banner"] = banner
            return self.asset(protocol="SSH", protocol_version=ver, extra=info, **common)
        # IKEv2
        chosen = [s.ike for s in ss if s.ike]
        names = sorted({n for c in chosen for n in c.names})
        groups_used = {g for c in chosen for g in (c.group, *c.additional)}
        info["weak_algorithms"] = sorted(n for n in names if n in ike_probe.WEAK)
        info["ike"] = {"chosen": dict(ciphers.most_common())}
        for name in ("fragmentation", "intermediate"):
            seen = [s.ike_notify[name] for s in ss if name in s.ike_notify and s.ike_notify[name][0]]
            if seen:  # a gateway only answers these when the client offered them
                info["ike"][name] = any(agreed for _offered, agreed in seen)
        return self.asset(protocol="IKEv2", protocol_version="2", extra=info,
                          cipher_suites=[n for n in names if n not in groups_used], **common)  # fmt: skip
