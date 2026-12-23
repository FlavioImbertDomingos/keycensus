"""QUIC (HTTP/3) key exchange: the Initial packet protection against RFC 9001's test vectors, then the
probe against a real QUIC server (aioquic), with and without a Retry, hybrid and classical."""

from __future__ import annotations

import asyncio
import datetime
import socket
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import quic_probe as q
from keycensus.collectors.tls_endpoint import quic_asset
from keycensus.collectors.tls_groups import GROUPS

from .conftest import make_asset

# ---------------------------------------------------------------- packet protection


def test_initial_keys_match_rfc9001_appendix_a():
    dcid = bytes.fromhex("8394c8f03e515708")
    c, s = q.initial_keys(dcid, "client"), q.initial_keys(dcid, "server")
    assert (c.key.hex(), c.iv.hex(), c.hp.hex()) == (
        "1f369613dd76d5467730efcbe3b1a22d",
        "fa044b2f42a3fd3b46fb255c",
        "9f50449e04a0e810283a1e9933adedd2",
    )
    assert (s.key.hex(), s.iv.hex(), s.hp.hex()) == (
        "cf3a5331653c364c88f0f379b6067e37",
        "0ac1493ca1905853b0bba03e",
        "c206b8d9b9f0f37644430b490eeaa314",
    )


@pytest.mark.parametrize("n", [0, 37, 63, 64, 15293, 16383, 16384, 494878333, 151288809941952652])
def test_varint_round_trip(n):
    enc = q.varint(n)
    assert q.read_varint(enc, 0) == (n, len(enc))


def test_initial_packet_round_trip_and_padding():
    dcid, scid = bytes(range(8)), bytes(range(8, 16))
    keys = q.initial_keys(dcid, "client")
    pkt = q.protect_initial(keys, dcid, scid, b"", 0, q.crypto_frame(0, b"hello"))
    assert len(pkt) == q.MIN_DATAGRAM
    (p,) = q.split_datagram(pkt, keys)
    assert p.kind == "initial" and p.dcid == dcid and p.scid == scid
    crypto, close = q.frames(p.payload)
    assert crypto == [(0, b"hello")] and close is None


def test_quic_client_hello_has_alpn_transport_parameters_and_no_session_id():
    hello = q.quic_client_hello("example.com", b"\x01" * 8)
    assert hello[0] == 0x01
    assert hello[4 + 2 + 32] == 0  # legacy_session_id is empty in QUIC (RFC 9001 8.4)
    assert b"\x00\x10" in hello and b"h3" in hello and b"\x00\x39" in hello
    assert len(hello) > q._CHUNK  # the ML-KEM share does not fit one packet: it is split across two


# ---------------------------------------------------------------- against aioquic

aioquic = pytest.importorskip("aioquic")
from aioquic import tls as aioquic_tls  # noqa: E402
from aioquic.asyncio import serve  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402

HAS_MLKEM = hasattr(aioquic_tls.Group, "X25519MLKEM768")


@pytest.fixture(scope="module")
def cert_files(tmp_path_factory):
    d = tmp_path_factory.mktemp("quic")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))  # fmt: skip
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))  # fmt: skip
    return d / "c.pem", d / "k.pem"


def _server(cert_files, retry=False) -> int:
    """A QUIC (HTTP/3 ALPN) server on a free UDP port, in a daemon thread; returns the port."""
    ready: dict = {}
    started = threading.Event()

    def run():
        cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
        cfg.load_cert_chain(str(cert_files[0]), str(cert_files[1]))
        loop = asyncio.new_event_loop()
        server = loop.run_until_complete(serve("127.0.0.1", 0, configuration=cfg, retry=retry))
        ready["port"] = server._transport.get_extra_info("sockname")[1]
        started.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert started.wait(10)
    return ready["port"]


@pytest.fixture
def classical(monkeypatch):
    """Servers started while this is active offer no ML-KEM, as most QUIC stacks did until 2025."""
    real = aioquic_tls.Context.__init__

    def init(self, *a, **kw):
        real(self, *a, **kw)
        self._supported_groups = [g for g in self._supported_groups if g != 0x11EC]

    monkeypatch.setattr(aioquic_tls.Context, "__init__", init)


@pytest.mark.skipif(not HAS_MLKEM, reason="this aioquic has no X25519MLKEM768")
def test_probe_reads_the_hybrid_group_and_cipher(cert_files):
    r = q.probe("127.0.0.1", _server(cert_files), timeout=3)
    assert r.outcome == "selected" and r.version == "1"
    assert r.group_name == "X25519MLKEM768" and r.cipher_name.startswith("TLS_AES_")
    assert not r.address_validation


def test_probe_reads_a_classical_group(cert_files, classical):
    r = q.probe("127.0.0.1", _server(cert_files), timeout=3)
    assert r.outcome == "selected" and r.group_name == "x25519"


def test_probe_follows_a_retry(cert_files, classical):
    r = q.probe("127.0.0.1", _server(cert_files, retry=True), timeout=3)
    assert r.outcome == "selected" and r.address_validation and r.group_name == "x25519"


def test_probe_reports_a_refusal(cert_files):
    r = q.probe("127.0.0.1", _server(cert_files), timeout=3, alpn="nope")
    assert r.outcome == "closed" and "no_application_protocol" in r.detail


def test_probe_with_nothing_listening():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert q.probe("127.0.0.1", port, timeout=0.5).outcome in ("no-answer", "error")


# ---------------------------------------------------------------- assets and the rule


def _tcp(kex):
    return make_asset(kind="protocol", name="web:443", protocol="TLS", key_exchange=kex, location="web:443",
                      extra={})  # fmt: skip


class _C:
    def asset(self, **kw):
        return make_asset(**kw)


def test_quic_asset_records_both_paths():
    tcp = _tcp("X25519MLKEM768")
    a = quic_asset(_C(), "web", 443, q.QuicReply("selected", "1", 0x001D, 0x1301), tcp)
    assert a.protocol == "QUIC" and a.name == "web:443/udp" and a.key_exchange == "x25519"
    assert a.cipher_suites == ["TLS_AES_128_GCM_SHA256"]
    assert a.extra["tcp_key_exchange"] == "X25519MLKEM768" and a.extra["tcp_endpoint"] == "web:443"


def test_no_quic_answer_is_noted_on_the_tcp_endpoint():
    tcp = _tcp("x25519")
    assert quic_asset(_C(), "web", 443, q.QuicReply("no-answer"), tcp) is None
    assert tcp.extra["quic"]["outcome"] == "no-answer"


def _rules(quic_kex, tcp_kex):
    tcp = _tcp(tcp_kex)
    code = next(c for c, (n, _) in GROUPS.items() if n == quic_kex)
    a = quic_asset(_C(), "web", 443, q.QuicReply("selected", "1", code, 0x1301), tcp)
    return {f.rule_id: f for f in evaluate([a], Policy.default())}


def test_classical_http3_behind_hybrid_tcp_is_a_finding():
    found = _rules("x25519", "X25519MLKEM768")
    f = found["quic-key-exchange-differs"]
    assert f.severity == "medium" and "HTTP/3" in f.title
    assert "quantum-vulnerable-key-exchange" in found
    assert "QUIC" in found["quantum-vulnerable-key-exchange"].remediation


def test_hybrid_http3_with_classical_tcp_is_a_finding_too():
    assert "quic-key-exchange-differs" in _rules("X25519MLKEM768", "x25519")


def test_same_key_exchange_both_ways_is_not():
    assert "quic-key-exchange-differs" not in _rules("x25519", "secp256r1")
    assert "quic-key-exchange-differs" not in _rules("X25519MLKEM768", "X25519MLKEM768")
