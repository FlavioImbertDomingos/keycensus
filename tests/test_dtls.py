"""The `dtls` source: DTLS 1.0, 1.2 and 1.3 servers, their cookies, groups and certificates.

The servers here are recordings of real ones: OpenSSL 4.1.0 (DTLS 1.3, with and without ML-KEM) and OpenSSL
3.0 (DTLS 1.2 and 1.0), each driven by the probe through tests/integration/dtls_relay.py, every datagram
kept (tests/fixtures/dtls). A replay server answers each new client with the next recorded conversation, so
the probe meets exactly the flights those servers sent: HelloVerifyRequest and HelloRetryRequest cookies,
fragmented flights, alerts. tests/integration/dtls_check.sh runs the same against live servers in CI.
"""

from __future__ import annotations

import json
import socket
import threading

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, dtls_probe
from keycensus.exporters import FORMATS, cbom, render_format
from keycensus.model import Inventory, utcnow

from .conftest import FIXTURES, source
from .pcapwriter import udp, write_pcap

D = FIXTURES / "dtls"


class Replay:
    """Answers the n-th client to write with the n-th recorded conversation, round by round."""

    def __init__(self, name: str):
        self.convs = json.loads((D / f"{name}.json").read_text(encoding="utf-8"))["conversations"]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.state: dict[tuple, list[int]] = {}  # client -> [conversation, round, datagrams seen in the round]
        self.seen: list[tuple[tuple, bytes]] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            self.seen.append((addr, data))
            st = self.state.setdefault(addr, [len(self.state), 0, 0])
            if st[0] >= len(self.convs) or st[1] >= len(self.convs[st[0]]):
                continue
            rnd = self.convs[st[0]][st[1]]
            st[2] += 1
            if st[2] >= len(rnd["client"]):
                for hexdata in rnd["server"]:
                    self.sock.sendto(bytes.fromhex(hexdata), addr)
                st[1], st[2] = st[1] + 1, 0

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def replay():
    made = []

    def make(name):
        r = Replay(name)
        made.append(r)
        return r

    yield make
    for r in made:
        r.close()


def scan(port: int, **opts):
    r = build(source("udp", "dtls", endpoints=[f"127.0.0.1:{port}"], timeout=2, **opts)).run()
    return r, {a.kind: a for a in r.assets}, {f.rule_id: f for f in evaluate(r.assets, Policy.default())}


def test_dtls13_with_ml_kem_openssl41(replay):
    srv = replay("openssl41-dtls13-hybrid")
    r, by, found = scan(srv.port)
    ep = by["protocol"]
    assert (ep.protocol, ep.protocol_version, ep.name) == ("DTLS", "DTLSv1.3", f"127.0.0.1:{srv.port}/udp")
    assert ep.key_exchange == "X25519MLKEM768" and ep.cipher_suites == ["TLS_AES_128_GCM_SHA256"]
    assert ep.extra["address_validation"] == "hrr"  # OpenSSL 4.1 checks the address with a cookie in an HRR
    assert ep.extra["dtls12_key_exchange"] == "x25519" and ep.weak_versions_accepted == []
    cert = by["certificate"]  # encrypted in 1.3: read from the DTLS 1.2 offer
    assert cert.name == "dtls.example.test" and cert.algorithm == "EC" and cert.extra["served_by"] == [ep.name]
    assert "hybrid-key-exchange" in found and "tls13-not-offered" not in found
    assert "quantum-vulnerable-key-exchange" not in found


def test_dtls13_on_a_classical_group(replay):
    srv = replay("openssl41-dtls13-classical")
    _, by, found = scan(srv.port)
    ep = by["protocol"]
    assert ep.protocol_version == "DTLSv1.3" and ep.key_exchange == "x25519"
    assert ep.extra["key_exchange"]["pq_supported"] == []  # the ML-KEM-only offer was refused
    assert ep.extra["dtls"]["support"]["outcome"] == "alert"
    kex = found["quantum-vulnerable-key-exchange"]
    assert "already runs DTLS 1.3" in kex.remediation


def test_dtls12_openssl30(replay):
    srv = replay("openssl30-dtls12")
    _, by, found = scan(srv.port)
    ep = by["protocol"]
    assert ep.protocol_version == "DTLSv1.2" and ep.cipher_suites == ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
    assert ep.extra["address_validation"] == "hvr" and ep.extra["server_signature"] == "ecdsa_secp256r1_sha256"
    assert by["certificate"].curve == "P-256"
    assert found["tls13-not-offered"].title == "Endpoint does not offer DTLS 1.3"
    assert "Hybrid key exchange needs DTLS 1.3" in found["quantum-vulnerable-key-exchange"].remediation
    assert "tls-weak-protocol" not in found


def test_dtls10_still_accepted(replay):
    srv = replay("openssl30-dtls10")
    _, by, found = scan(srv.port)
    ep = by["protocol"]
    assert ep.protocol_version == "DTLSv1.0" and ep.weak_versions_accepted == ["DTLSv1.0"]
    assert ep.cipher_suites == ["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"]
    assert "below DTLS 1.2" in found["tls-weak-protocol"].remediation


def test_the_client_hello_fits_under_the_mtu():
    suites = dtls_probe.SUITES_13 + dtls_probe.SUITES_12
    versions = [dtls_probe.DTLS13, dtls_probe.DTLS12]
    body = dtls_probe.client_hello("dtls.example.test", versions, suites, [0x11EC, 0x001D], [0x11EC, 0x001D])
    grams = dtls_probe.datagrams(body, 0, 0, dtls_probe.DTLS12)
    assert len(body) > 1200 and len(grams) == 2 and all(len(g) <= dtls_probe.FRAGMENT + 25 for g in grams)
    flight = dtls_probe.Flight()
    for g in reversed(grams):  # out of order, as UDP may deliver them
        flight.add(g)
    assert flight.messages() == [(1, body)]


def test_no_answer_is_an_unknown_endpoint():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))  # bound, never answers
    try:
        _, by, _ = scan(s.getsockname()[1], probe_legacy=False)
    finally:
        s.close()
    assert by["protocol"].state == "unknown" and "no DTLS answer" in by["protocol"].extra["error"]


def test_network_discovery_on_udp_443_next_to_tls(replay):
    srv = replay("openssl30-dtls12")
    r = build(source("net", "network", cidrs=["127.0.0.1"], ports={f"{srv.port}/udp": "dtls"}, timeout=2)).run()
    ep = next(a for a in r.assets if a.kind == "protocol")
    assert ep.protocol == "DTLS" and ep.extra["service"] == "dtls" and ep.extra["discovered_by"] == "network"


def test_outputs_and_a_capture_of_the_same_conversation(replay, tmp_path, cdx_validator):
    srv = replay("openssl41-dtls13-hybrid")
    r, by, _ = scan(srv.port)
    inv = Inventory(generated_at=utcnow(), sources=[r])
    inv.findings = evaluate(inv.assets, Policy.default())
    bom = json.loads(cbom.render(inv, "1.6"))
    cdx_validator.validate(bom)
    comp = next(c for c in bom["components"] if c["bom-ref"] == by["protocol"].id)
    pp = comp["cryptoProperties"]["protocolProperties"]
    assert pp == {"type": "tls", "version": "DTLS 1.3", "cipherSuites": [{"name": "TLS_AES_128_GCM_SHA256"}]}
    for fmt in FORMATS:
        assert render_format(fmt, inv)
    # the recorded datagrams, as a pcap: the capture source reads the same conversations passively
    ips = []
    for n, conv in enumerate(json.loads((D / "openssl41-dtls13-hybrid.json").read_text())["conversations"]):
        for rnd in conv:
            ips += [udp("10.0.0.5", 40000 + n, "10.0.0.9", 443, bytes.fromhex(h)) for h in rnd["client"]]
            ips += [udp("10.0.0.9", 443, "10.0.0.5", 40000 + n, bytes.fromhex(h)) for h in rnd["server"]]
    cap = build(source("span", "capture", paths=[str(write_pcap(tmp_path / "dtls.pcap", ips))])).run()
    ep = next(a for a in cap.assets if a.kind == "protocol")
    assert ep.protocol == "DTLS" and ep.name == "10.0.0.9:443/udp"
    assert ep.extra["key_exchange"]["seen"] == {"X25519MLKEM768": 1, "x25519": 1}  # the 1.3 and the 1.2 offers
    assert ep.extra["capture"]["versions"] == {"DTLSv1.3": 1, "DTLSv1.2": 1}
    assert any(a.kind == "certificate" and a.name == "dtls.example.test" for a in cap.assets)
