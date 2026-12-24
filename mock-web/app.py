"""A pretend public website for the demo, half-way through its post-quantum migration.

TLS on TCP (Python's ssl on OpenSSL 3.5) negotiates the hybrid X25519MLKEM768 and advertises HTTP/3
with Alt-Svc, but the HTTP/3 server on the same UDP port (aioquic) has had ML-KEM left off, the way a
separately configured QUIC stack often is. Browsers that switch to HTTP/3 get the classical x25519,
which is what `probe_quic` and the quic-key-exchange-differs finding are for. Nothing here is a real site."""

import asyncio
import datetime
import os
import ssl
from pathlib import Path

from aioquic import tls as aioquic_tls
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PORT = int(os.environ.get("WEB_PORT", "8444"))
HOST = os.environ.get("WEB_HOST", "web")
BODY = b"<!doctype html><title>Demo Bank</title><p>Welcome to Demo Bank (a KeyCensus demo site).</p>\n"

# HTTP/3 left without ML-KEM: aioquic offers X25519MLKEM768 by default, so take it out.
_init = aioquic_tls.Context.__init__


def _classical(self, *a, **kw):
    _init(self, *a, **kw)
    self._supported_groups = [g for g in self._supported_groups if g != aioquic_tls.Group.X25519MLKEM768]


aioquic_tls.Context.__init__ = _classical


def make_cert(d: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "www.demo.bank")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("www.demo.bank"), x509.DNSName(HOST)]), False)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    d.mkdir(exist_ok=True)
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))  # fmt: skip
    return d / "cert.pem", d / "key.pem"


class H3(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._h3 = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for ev in self._h3.handle_event(event):
            if isinstance(ev, HeadersReceived):
                self._h3.send_headers(ev.stream_id, [(b":status", b"200"), (b"content-type", b"text/html")])
                self._h3.send_data(ev.stream_id, BODY, end_stream=True)
        self.transmit()


async def http1(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(BODY)}\r\n"
                f'Alt-Svc: h3=":{PORT}"; ma=86400\r\nConnection: close\r\n\r\n')  # fmt: skip
        writer.write(head.encode() + BODY)
        await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def main() -> None:
    cert, key = make_cert(Path("/tmp/web"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)  # OpenSSL 3.5's default groups put X25519MLKEM768 first
    await asyncio.start_server(http1, "0.0.0.0", PORT, ssl=ctx)
    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(str(cert), str(key))
    await serve("0.0.0.0", PORT, configuration=cfg, create_protocol=H3)
    print(f"HTTPS on tcp/{PORT} ({ssl.OPENSSL_VERSION}), HTTP/3 on udp/{PORT}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
