"""Collector: what a TLS port actually negotiates.

    - name: edge
      type: tls
      endpoints:
        - api.example.com:443
        - 10.0.0.5:8443
        - ldap://dc01.corp.example.com       # LDAP StartTLS on 389 (or ldap://host:port)
        - ldaps://dc01.corp.example.com      # LDAP over TLS on 636
      timeout: 5
      probe_legacy: true      # also try TLS 1.0 / 1.1 handshakes to see if they are accepted
      probe_pqc: true         # which TLS 1.3 key exchange group: classical, hybrid or ML-KEM
      probe_quic: false       # also read the key exchange HTTP/3 gets over QUIC on the same UDP port
                              # (or give a port: probe_quic: 443); see quic_probe.py
      probe_http: false       # also send one HEAD / and keep the Server header, for the CPE name

Produces one `protocol` asset per endpoint (negotiated version + cipher suite,
plus which legacy versions the server *also* accepts, plus the TLS 1.3 key
exchange group a current browser would get), one `certificate` asset for the
leaf certificate and, on Python 3.13 and later, one for each CA certificate the
server sends in its chain (`served_chain_of` names the leaf). This is the "cipher suites and protocols in use" half of
PCI DSS 12.3.3. The key exchange probe is in `tls_groups.py`, StartTLS in `starttls.py`.

With `probe_quic`, each endpoint that answers QUIC on UDP also gets a `protocol` asset of its own
(protocol QUIC, name host:port/udp) with the group and cipher suite HTTP/3 clients get, and the
TCP endpoint's group in `extra.tcp_key_exchange`, so the two paths can be compared.
"""

from __future__ import annotations

import logging
import ssl
import warnings

from cryptography import x509

from ..model import KIND_PROTOCOL, STATE_ACTIVE, CryptoAsset
from . import quic_probe, tls_groups
from .base import Collector
from .starttls import open_socket
from .x509util import certificate_fields

log = logging.getLogger(__name__)

_LEGACY = [
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
]


_SCHEMES = {"https": (443, None), "tls": (443, None), "ldaps": (636, None), "ldap": (389, "ldap")}


def _parse_endpoint(ep: str) -> tuple[str, int, str | None]:
    """(host, port, starttls) from host:port, [v6]:port or scheme://host[:port]."""
    default_port, starttls = 443, None
    scheme, sep, rest = ep.partition("://")
    if sep:
        if scheme.lower() not in _SCHEMES:
            raise ValueError(f"unknown endpoint scheme {scheme!r}; use {', '.join(sorted(_SCHEMES))}")
        default_port, starttls = _SCHEMES[scheme.lower()]
        ep = rest.split("/", 1)[0]
    host, colon, port = ep.rpartition(":")
    if not colon or host.endswith(":") or (host.count(":") and not host.startswith("[")):
        return ep.strip("[]"), default_port, starttls  # no port, or a bare IPv6 literal
    return host.strip("[]"), int(port), starttls


class TlsCollector(Collector):
    type_name = "tls"

    def collect(self) -> list[CryptoAsset]:
        endpoints = self.opt.get("endpoints") or []
        if not endpoints:
            raise ValueError("tls collector needs 'endpoints'")
        timeout = float(self.opt.get("timeout", 5))
        probe_legacy = bool(self.opt.get("probe_legacy", True))
        probe_pqc = bool(self.opt.get("probe_pqc", True))
        probe_quic = self.opt.get("probe_quic", False)
        probe_http = bool(self.opt.get("probe_http", False))
        assets: list[CryptoAsset] = []
        for ep in endpoints:
            host, port, starttls = _parse_endpoint(str(ep))
            extra = {"starttls": starttls} if starttls else None
            try:
                found = scan_endpoint(self, host, port, timeout, probe_legacy, probe_pqc, extra=extra,
                                      starttls=starttls)  # fmt: skip
            except (OSError, ssl.SSLError) as exc:
                log.warning("[%s] %s:%d: %s", self.name, host, port, exc)
                found = [
                    self.asset(
                        kind=KIND_PROTOCOL,
                        name=f"{host}:{port}",
                        native_id=f"{host}:{port}",
                        protocol="TLS",
                        state="unknown",
                        location=f"{host}:{port}",
                        extra={"error": str(exc)},
                    )  # fmt: skip
                ]
            assets += found
            if probe_http and not starttls and found and found[0].state == STATE_ACTIVE:
                server = http_server(host, port, timeout)
                if server:
                    found[0].extra["http_server"] = server
            if probe_quic and not starttls:
                udp = port if probe_quic is True else int(probe_quic)
                quic = quic_asset(self, host, udp, quic_probe.probe(host, udp, timeout), found[0])
                if quic is not None:
                    assets.append(quic)
        return assets


def quic_asset(collector: Collector, host: str, port: int, reply: quic_probe.QuicReply,
               tcp: CryptoAsset | None) -> CryptoAsset | None:  # fmt: skip
    """The QUIC endpoint as a protocol asset, or None when nothing answers QUIC there (recorded on the TCP
    asset as extra.quic, so a missing HTTP/3 is visible without an asset of its own)."""
    if reply.outcome not in ("selected", "retry", "closed"):
        if tcp is not None:
            tcp.extra["quic"] = {"port": port, **reply.to_dict()}
        return None
    tcp_kex = tcp.key_exchange if tcp is not None else None
    kex = None
    if reply.group is not None:
        kex = {"negotiated": reply.group_name, "negotiated_kind": tls_groups.group_kind(reply.group),
               "pq_supported": [], "tls13": True, "detail": reply.detail, "probe": "quic-initial"}  # fmt: skip
    info = {
        "transport": "udp",
        "quic": {"port": port, **reply.to_dict()},
        "tcp_endpoint": f"{host}:{tcp_port}" if (tcp_port := _port_of(tcp)) else None,
        "tcp_key_exchange": tcp_kex,
        **({"key_exchange": kex} if kex else {}),
    }
    return collector.asset(
        kind=KIND_PROTOCOL,
        name=f"{host}:{port}/udp",
        native_id=f"{host}:{port}/udp",
        protocol="QUIC",
        protocol_version="TLSv1.3" if reply.group is not None else None,
        cipher_suites=[reply.cipher_name] if reply.cipher_name else [],
        state=STATE_ACTIVE if reply.group is not None else "unknown",
        location=f"{host}:{port}/udp",
        key_exchange=reply.group_name,
        extra=info,
    )


def http_server(host: str, port: int, timeout: float) -> str | None:
    """The Server header of the answer to one HEAD /, over TLS; None if there is no HTTP there."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    head = (f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: keycensus\r\nAccept: */*\r\n"
            "Connection: close\r\n\r\n").encode()  # fmt: skip
    try:
        with open_socket(host, port, timeout, None) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(head)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
    except (OSError, ssl.SSLError):
        return None
    lines = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    for line in lines[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "server" and value.strip():
            return value.strip()[:200]
    return None


def _port_of(asset: CryptoAsset | None) -> int | None:
    if asset is None or not asset.location:
        return None
    try:
        return int(str(asset.location).rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def scan_endpoint(collector: Collector, host: str, port: int, timeout: float, probe_legacy: bool,
                  probe_pqc: bool = True, extra: dict | None = None, starttls: str | None = None
                  ) -> list[CryptoAsset]:  # fmt: skip
    """Handshake once for version, cipher and certificate; optionally probe legacy versions and the
    TLS 1.3 key exchange group. With `starttls` ("ldap"), every connection upgrades first.
    Raises OSError / ssl.SSLError when the port does not speak TLS."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we're inventorying, not trusting
    with open_socket(host, port, timeout, starttls) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            version = tls.version() or "unknown"
            cipher = tls.cipher()  # (name, protocol, bits)
            der = tls.getpeercert(binary_form=True)
            chain = _served_chain(tls)
    cipher_name = cipher[0] if cipher else "unknown"

    weak_accepted: list[str] = []
    not_tested: list[str] = []
    if probe_legacy:
        for label, ver in _LEGACY:
            if not local_can_offer(ver):
                not_tested.append(label)  # this machine's OpenSSL will not send that hello: no answer either way
            elif _accepts(host, port, timeout, ver, starttls):
                weak_accepted.append(label)

    kex = tls_groups.assess(host, port, timeout, starttls=starttls) if probe_pqc and version == "TLSv1.3" else None
    info = {"cipher_bits": cipher[2] if cipher else None, **(extra or {})}
    if starttls:
        info["starttls"] = starttls
    if not ssl.HAS_TLSv1_3:
        info["client_offered_tls13"] = False  # so a TLS 1.2 answer says nothing about the server
    if not_tested:
        info["versions_not_tested"] = not_tested
        log.info("%s:%s: %s not tested: the local OpenSSL (%s) will not offer them", host, port,
                 ", ".join(not_tested), ssl.OPENSSL_VERSION)  # fmt: skip
    if kex is not None:
        info["key_exchange"] = kex.to_dict()

    proto = collector.asset(
        kind=KIND_PROTOCOL,
        name=f"{host}:{port}",
        native_id=f"{host}:{port}",
        protocol="TLS",
        protocol_version=version,
        cipher_suites=[cipher_name],
        weak_versions_accepted=weak_accepted,
        state=STATE_ACTIVE,
        location=f"{host}:{port}",
        key_exchange=kex.negotiated if kex else None,
        extra=info,
    )
    out = [proto]
    if der:
        cert = x509.load_der_x509_certificate(der)
        fields = certificate_fields(cert)
        fields["extra"].update(extra or {})
        out.append(
            collector.asset(
                native_id=f"{host}:{port}#{fields['fingerprint_sha256'][:16]}",
                location=f"{host}:{port}",
                hardware_backed=None,
                **fields,
            )
        )
        leaf_fp = fields["fingerprint_sha256"]
        for n, ca_der in enumerate(chain[1:], 1):
            try:
                ca_fields = certificate_fields(x509.load_der_x509_certificate(ca_der))
            except ValueError:
                continue
            if ca_fields["fingerprint_sha256"] == leaf_fp:
                continue
            ca_fields["extra"].update({"served_chain_of": leaf_fp, "chain_position": n, **(extra or {})})
            out.append(
                collector.asset(
                    native_id=f"{host}:{port}#chain{n}-{ca_fields['fingerprint_sha256'][:16]}",
                    location=f"{host}:{port}",
                    hardware_backed=None,
                    **ca_fields,
                )
            )
    return out


def _served_chain(tls: ssl.SSLSocket) -> list[bytes]:
    """The certificates the server sent, leaf first, as DER (Python 3.13+; older versions see the leaf only)."""
    get = getattr(tls, "get_unverified_chain", None)
    if get is None:
        return []
    try:
        return [bytes(c) for c in get() or [] if isinstance(c, (bytes, bytearray))]
    except (ssl.SSLError, ValueError, AttributeError):
        return []


def _legacy_context(version: ssl.TLSVersion) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # yes, we know TLS 1.0 is old
        ctx.minimum_version = version
        ctx.maximum_version = version
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


def local_can_offer(version: ssl.TLSVersion) -> bool:
    """Whether this machine's OpenSSL will send a ClientHello for `version` at all. Many builds and system
    crypto policies refuse TLS 1.0 and 1.1 locally; then a refusal says nothing about the server."""
    try:
        ctx = _legacy_context(version)
        obj = ctx.wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO(), server_hostname="probe.invalid")
        obj.do_handshake()
    except ssl.SSLWantReadError:
        return out.pending > 0  # a hello was written and it waits for the server: the version can be offered
    except (ValueError, ssl.SSLError):
        return False
    return False


def _accepts(host: str, port: int, timeout: float, version: ssl.TLSVersion, starttls: str | None = None) -> bool:
    try:
        ctx = _legacy_context(version)
    except (ValueError, ssl.SSLError):
        return False  # local_can_offer() is asked first; this only guards a race with a policy change
    try:
        with open_socket(host, port, timeout, starttls) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (OSError, ssl.SSLError):
        return False
