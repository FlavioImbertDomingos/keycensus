"""The IKEv2 probe, the `ike` source, the `network` collector's `ike` ports, and their findings.

A fake gateway in this file answers IKE_SA_INIT the way strongSwan does: it picks the first of its configured
proposals that the offer covers, asks for another key exchange group with INVALID_KE_PAYLOAD, and can ask for
a COOKIE. The probe was also run against strongSwan 6.0.4 with and without ML-KEM; with
KEYCENSUS_STRONGSWAN=host:port the last test repeats that against a running gateway.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import threading

import pytest

from keycensus.analysis import strength
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, ike_probe
from keycensus.exporters import cbom
from keycensus.model import Inventory, SourceResult, utcnow

from .conftest import source

P = ike_probe
# (encryption id, key length, prf, integrity or None, group, additional group or None)
HYBRID = (20, 256, 6, None, 31, 36)
CLASSICAL = (12, 256, 5, 12, 19, None)
LEGACY = (3, None, 2, 2, 2, None)
GROUP24 = (12, 256, 5, 12, 24, None)
SHA1_ONLY = (12, 128, 2, 2, 14, None)


def _offer(msg: bytes) -> tuple[bytes, list[list[tuple[int, int, int | None]]], int | None, bytes | None]:
    """The initiator SPI, proposals, KE group and cookie of an IKE_SA_INIT request."""
    spi, nxt, p, proposals, group, cookie = msg[:8], msg[16], 28, [], None, None
    while nxt:
        kind, (nxt, _c, plen) = nxt, struct.unpack(">BBH", msg[p : p + 4])
        body = msg[p + 4 : p + plen]
        if kind == P.PL_NOTIFY and struct.unpack(">H", body[2:4])[0] == P.COOKIE:
            cookie = body[4:]
        elif kind == P.PL_KE:
            group = struct.unpack(">H", body[:2])[0]
        elif kind == P.PL_SA:
            q = 0
            while q < len(body):
                more, _r, plen2, _n, _pr, _s, count = struct.unpack(">BBHBBBB", body[q : q + 8])
                t, ts = q + 8, []
                for _ in range(count):
                    _m, _r2, tlen, ttype, _r3, tid = struct.unpack(">BBHBBH", body[t : t + 8])
                    keylen = struct.unpack(">H", body[t + 10 : t + 12])[0] if tlen > 8 else None
                    ts.append((ttype, tid, keylen))
                    t += tlen
                proposals.append(ts)
                q += plen2
                if not more:
                    break
        p += plen
    return spi, proposals, group, cookie


def _covers(offer, conf) -> bool:
    enc, keylen, prf, integ, group, add = conf
    have = set(offer)
    needs = [(P.T_ENCR, enc, keylen), (P.T_PRF, prf, None), (P.T_KE, group, None)]
    if integ is not None:
        needs.append((P.T_INTEG, integ, None))
    if add is not None:
        needs.append((6, add, None))
    elif any(t == 6 for t, _i, _k in offer) and (6, 0, None) not in have:
        return False
    return all(n in have for n in needs)


class FakeGateway:
    def __init__(self, proposals, cookie=False, port_500=False, before_rfc9370=False):
        self.proposals, self.cookie, self.old = proposals, cookie, before_rfc9370
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.seen: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self):
        self.sock.close()

    def _reply(self, spi: bytes, payloads: list[tuple[int, bytes]]) -> bytes:
        body = b""
        for i, (_k, data) in enumerate(payloads):
            nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
            body += struct.pack(">BBH", nxt, 0, 4 + len(data)) + data
        head = spi + os.urandom(8) + struct.pack(">BBBBII", payloads[0][0], 0x20, 34, 0x20, 0, 28 + len(body))
        return head + body

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            marker = data[:4] == b"\0\0\0\0"
            msg = data[4:] if marker else data
            self.seen.append(msg)
            spi, offers, group, cookie = _offer(msg)
            if self.old:  # a proposal with an unknown transform type is rejected (RFC 7296, 3.3.6)
                offers = [o for o in offers if all(t < 6 for t, _i, _k in o)]
            notify = lambda t, d=b"": (P.PL_NOTIFY, struct.pack(">BBH", 0, 0, t) + d)  # noqa: E731
            if self.cookie and cookie != b"c00k1e":
                out = self._reply(spi, [notify(P.COOKIE, b"c00k1e")])
            else:
                pick = next(((c, o) for c in self.proposals for o in offers if _covers(o, c)), None)
                if pick is None:
                    out = self._reply(spi, [notify(P.NO_PROPOSAL_CHOSEN)])
                elif pick[0][4] != group:
                    out = self._reply(spi, [notify(P.INVALID_KE_PAYLOAD, struct.pack(">H", pick[0][4]))])
                else:
                    enc, keylen, prf, integ, g, add = pick[0]
                    ts = [(P.T_ENCR, enc, keylen), (P.T_PRF, prf, None), *([(P.T_INTEG, integ, None)] if integ else []),
                          (P.T_KE, g, None), *([(6, add, None)] if add else [])]  # fmt: skip
                    sa = P._proposal(1, ts, True)
                    ke = struct.pack(">HH", g, 0) + b"\1" * 32
                    out = self._reply(spi, [(P.PL_SA, sa), (P.PL_KE, ke), (P.PL_NONCE, os.urandom(32)),
                                            notify(P.INTERMEDIATE_SUPPORTED)])  # fmt: skip
            self.sock.sendto((b"\0\0\0\0" if marker else b"") + out, addr)


@pytest.fixture
def gateway():
    made = []

    def make(*proposals, **kw):
        gw = FakeGateway(list(proposals), **kw)
        made.append(gw)
        return gw

    yield make
    for gw in made:
        gw.close()


def test_a_gateway_with_ml_kem_is_hybrid(gateway):
    gw = gateway(HYBRID)
    info = P.probe("127.0.0.1", gw.port, 2)
    assert info.chosen.key_exchange == "curve25519+ml-kem-768" and info.intermediate
    assert info.chosen.names == ["aes-gcm-16-256", "hmac-sha2-384", "curve25519", "ml-kem-768"]
    assert info.weak_accepted == [] and set(info.refused) == {"weak-groups", "subgroup-groups", "weak-ciphers",
                                                                "weak-hashes"}  # fmt: skip
    assert all(m.startswith(b"\0" * 4) is False for m in gw.seen)  # the fake strips the marker; port != 500 sends it
    q, _ = strength.key_exchange_class(info.chosen.key_exchange)
    assert q == strength.QUANTUM_HYBRID


def test_a_gateway_older_than_rfc_9370_is_read(gateway):
    gw = gateway(CLASSICAL, before_rfc9370=True)
    info = P.probe("127.0.0.1", gw.port, 2)
    assert info.chosen.key_exchange == "ecp256" and "modern" not in info.refused


def test_the_probe_follows_invalid_ke_and_cookies(gateway):
    gw = gateway(CLASSICAL, cookie=True)
    info = P.probe("127.0.0.1", gw.port, 2, probe_weak=False)
    assert info.chosen.key_exchange == "ecp256" and info.cookie
    # cookie, INVALID_KE_PAYLOAD for ecp256, then a new initiator SPI needs a new cookie, then the answer
    assert info.requests == 4


def test_a_mixed_legacy_proposal_is_found(gateway):
    gw = gateway(CLASSICAL, LEGACY)
    info = P.probe("127.0.0.1", gw.port, 2)
    assert info.chosen.key_exchange == "ecp256"
    assert info.weak_accepted == ["3des", "hmac-sha1", "hmac-sha1-96", "modp1024"]


def test_a_gateway_that_only_takes_weak_hashes(gateway):
    gw = gateway(SHA1_ONLY)
    info = P.probe("127.0.0.1", gw.port, 2)
    assert info.refused["modern"] == "NO_PROPOSAL_CHOSEN" and info.chosen.key_exchange == "modp2048"
    assert info.weak_accepted == ["hmac-sha1", "hmac-sha1-96"]


def test_groups_22_to_24_are_found_beside_a_weak_modp_group(gateway):
    gw = gateway(CLASSICAL, LEGACY, GROUP24)
    a = build(source("vpn", "ike", endpoints=[f"127.0.0.1:{gw.port}"], timeout=2)).run().assets[0]
    assert {"modp1024", "modp2048s256"} <= set(a.extra["weak_algorithms"])
    f = {x.rule_id: x for x in evaluate([a], Policy.default())}["ike-weak-algorithm"]
    assert f.severity == "high" and "FIPS 186-type" in f.detail and "US-PQC-STATEMENT-2026" in f.controls


def test_the_probe_sends_group_22_to_24_values_in_the_subgroup():
    # q from RFC 5114, sections 2.1 to 2.3
    orders = {
        22: 0xF518AA8781A8DF278ABA4E7D64B7CB9D49462353,
        23: 0x801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB,
        24: 0x8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3,
    }
    for group, q in orders.items():
        p, g, bits = P.SUBGROUP_GROUPS[group]
        assert (p - 1) % q == 0 and pow(g, q, p) == 1 and q.bit_length() == bits
        value = P._ke_value(group)
        assert len(value) == (128 if group == 22 else 256) and 1 < int.from_bytes(value) < p
        assert pow(int.from_bytes(value), q, p) == 1


def test_no_answer_and_refusals_are_errors(gateway):
    gw = gateway(LEGACY)
    with pytest.raises(P.IkeError, match="refused every offer"):
        P.probe("127.0.0.1", gw.port, 1, probe_weak=False)
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    try:
        with pytest.raises(P.IkeError, match="no IKE answer"):
            P.probe("127.0.0.1", silent.getsockname()[1], 0.3)
    finally:
        silent.close()


def _bom(assets):
    return cbom.build(Inventory(generated_at=utcnow(), sources=[SourceResult(name="vpn", type="ike", assets=assets)]))


def _findings(assets):
    return {(f.rule_id, f.severity) for f in evaluate(assets, Policy.default())}


def test_the_ike_source_and_its_findings(gateway):
    hybrid, legacy = gateway(HYBRID), gateway(CLASSICAL, LEGACY)
    res = build(source("vpn", "ike", endpoints=[f"127.0.0.1:{hybrid.port}", f"127.0.0.1:{legacy.port}"],
                       timeout=2)).run()  # fmt: skip
    assert res.error is None
    a, b = sorted(res.assets, key=lambda x: x.name != f"127.0.0.1:{hybrid.port}")
    assert (a.protocol, a.key_exchange, a.location) == (
        "IKEv2",
        "curve25519+ml-kem-768",
        f"127.0.0.1:{hybrid.port}/udp",
    )
    assert a.extra["key_exchange"]["pq_supported"] == ["curve25519+ml-kem-768"]
    assert _findings([a]) >= {("hybrid-key-exchange", "info")} and not any(r == "ike-weak-algorithm"
                                                                          for r, _ in _findings([a]))  # fmt: skip
    found = {f.rule_id: f for f in evaluate([b], Policy.default())}
    assert found["ike-weak-algorithm"].severity == "high" and "modp1024" in found["ike-weak-algorithm"].title
    assert "ke1_mlkem768" in found["quantum-vulnerable-key-exchange"].remediation
    comp = next(c for c in _bom([a, b])["components"] if c["bom-ref"] == a.id)
    assert comp["cryptoProperties"]["protocolProperties"]["type"] == "ike"


def test_a_gateway_without_ike_fragmentation(gateway):
    gw = gateway(HYBRID)  # the fake gateway agrees to IKE_INTERMEDIATE but not to fragmentation
    a = build(source("vpn", "ike", endpoints=[f"127.0.0.1:{gw.port}"], timeout=2, probe_weak=False)).run().assets[0]
    assert a.extra["ike"]["intermediate"] is True and a.extra["ike"]["fragmentation"] is False
    f = {f.rule_id: f for f in evaluate([a], Policy.default())}["ike-pq-extensions-missing"]
    assert f.severity == "info" and "RFC 7383" in f.title and "RFC 9242" not in f.title
    a.extra["ike"]["fragmentation"] = True
    assert "ike-pq-extensions-missing" not in {f.rule_id for f in evaluate([a], Policy.default())}


def test_notify_types_reads_requests_and_answers():
    offer = P.build(b"\x05" * 8, [[(P.T_ENCR, 20, 256), (P.T_PRF, 7, None), (P.T_KE, 31, None)]], 31)
    assert {P.INTERMEDIATE_SUPPORTED, P.FRAGMENTATION_SUPPORTED} <= P.notify_types(offer)
    assert P.notify_types(b"short") == set() and P.notify_types(offer[:40]) <= {P.INTERMEDIATE_SUPPORTED}


def test_the_cbom_validates(gateway, cdx_validator):
    gw = gateway(HYBRID)
    assets = build(source("vpn", "ike", endpoints=[f"127.0.0.1:{gw.port}"], timeout=2)).run().assets
    errors = list(cdx_validator.iter_errors(json.loads(json.dumps(_bom(assets)))))
    assert not errors, errors[0].message


def test_an_unreachable_gateway_is_an_unknown_asset():
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    try:
        res = build(source("vpn", "ike", endpoints=[f"127.0.0.1:{silent.getsockname()[1]}"], timeout=0.3)).run()
    finally:
        silent.close()
    (a,) = res.assets
    assert a.state == "unknown" and "no IKE answer" in a.extra["error"]


def test_network_probes_ike_ports_without_a_tcp_connect(gateway):
    gw = gateway(HYBRID)
    col = build(source("net", "network", cidrs=["127.0.0.1"], ports={gw.port: "ike"}, timeout=2))
    (a,) = col.collect()
    assert a.protocol == "IKEv2" and a.extra["discovered_by"] == "network" and a.extra["service"] == "ike"


@pytest.mark.skipif(not os.environ.get("KEYCENSUS_STRONGSWAN"), reason="set KEYCENSUS_STRONGSWAN=host:port")
def test_against_a_real_strongswan():
    host, _, port = os.environ["KEYCENSUS_STRONGSWAN"].rpartition(":")
    info = P.probe(host, int(port), 3)
    assert info.chosen.key_exchange and info.requests >= 1
    want = os.environ.get("KEYCENSUS_STRONGSWAN_EXPECT")
    if want:
        assert info.chosen.key_exchange == want
