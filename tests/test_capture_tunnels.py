"""The capture source on VPN tunnels and plaintext protocols, from traffic recorded with tcpdump.

tests/fixtures/capture/ holds real connections between two network namespaces:

* openvpn-*.pcap.gz: OpenVPN 2.6.19 client and server (OpenSSL 3.0) over UDP with no control channel
  protection (`udp`), `tls-auth` with SHA-1 and SHA-256 HMACs, `tls-crypt`, `tls-crypt-v2`, over TCP, and with
  `tls-groups secp384r1`. OpenVPN's own log gave the key exchange: X25519, and P-384 for `groups`.
* wireguard.pcap.gz: wireguard-go peers with a preshared key, one handshake and two pings.
* cleartext.pcap.gz: Python's http.server (a redirect to HTTPS, a CRL download, a page behind Basic auth),
  pyftpdlib (a login), aiosmtpd (AUTH PLAIN in the clear, and a STARTTLS session), BusyBox telnetd (a login),
  OpenLDAP slapd (a simple bind with a password, an anonymous search, a StartTLS request), net-snmp (a v2c and
  a v3 request) and pymodbus (a read and a write).
"""

from __future__ import annotations

import json
import os
import shutil
from collections import Counter
from pathlib import Path

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, cleartext, openvpn

from .conftest import source

FIX = Path(__file__).parent / "fixtures" / "capture"


def _scan(tmp_path, *names):
    for n in names:
        shutil.copy(FIX / n, tmp_path / n)
    res = build(source("wire", "capture", paths=[str(tmp_path)])).run()
    assert res.error is None
    return res.assets


def _one(assets, protocol):
    found = [a for a in assets if a.kind == "protocol" and a.protocol == protocol]
    assert len(found) == 1, [a.name for a in assets]
    return found[0]


@pytest.mark.parametrize(
    "name,wrap,kex",
    [
        ("udp", "none", "x25519"),
        ("tlsauth", "tls-auth", "x25519"),
        ("tlsauth256", "tls-auth", "x25519"),
        ("groups", "none", "secp384r1"),
    ],
)
def test_openvpn_handshakes_read_through_the_control_channel(tmp_path, name, wrap, kex):
    a = _one(_scan(tmp_path, f"openvpn-{name}.pcap.gz"), "OpenVPN")
    assert a.name == "10.50.0.2:1194/udp" and a.extra["transport"] == "udp"
    assert a.extra["openvpn"]["control_channel"] == {wrap: 1}
    assert a.key_exchange == kex and a.extra["capture"]["versions"] == {"TLSv1.3": 1}
    assert a.cipher_suites == ["TLS_AES_256_GCM_SHA384"]
    assert a.extra["capture"]["client_hellos"] == 1
    f = {f.rule_id: f for f in evaluate([a], Policy.default())}["quantum-vulnerable-key-exchange"]
    assert "OpenVPN" in f.title and "tls-groups" in f.remediation


@pytest.mark.parametrize("name,wrap", [("tlscrypt", "tls-crypt"), ("v2", "tls-crypt-v2")])
def test_tls_crypt_hides_the_handshake(tmp_path, name, wrap):
    a = _one(_scan(tmp_path, f"openvpn-{name}.pcap.gz"), "OpenVPN")
    assert a.extra["openvpn"]["control_channel"] == {wrap: 1}
    assert a.key_exchange is None and "files source" in a.extra["note"]
    assert not evaluate([a], Policy.default())


def test_openvpn_over_tcp(tmp_path):
    a = _one(_scan(tmp_path, "openvpn-tcp.pcap.gz"), "OpenVPN")
    assert a.name == "10.50.0.2:1194" and a.extra["transport"] == "tcp" and a.key_exchange == "x25519"


def test_wireguard_handshakes(tmp_path):
    a = _one(_scan(tmp_path, "wireguard.pcap.gz"), "WireGuard")
    assert a.name == "10.50.0.2:51821/udp" and a.key_exchange == "x25519"
    assert a.extra["capture"]["handshakes"] == 1 and a.extra["capture"]["peers"] == 1
    assert "PresharedKey" in a.extra["note"]
    f = {f.rule_id: f for f in evaluate([a], Policy.default())}["quantum-vulnerable-key-exchange"]
    assert "WireGuard" in f.title and "PresharedKey" in f.remediation


def test_plaintext_protocols(tmp_path):
    assets = _scan(tmp_path, "cleartext.pcap.gz")
    by = {a.protocol: a.extra["cleartext"] for a in assets if a.kind == "protocol"}
    assert set(by) == {"HTTP", "FTP", "SMTP", "Telnet", "LDAP", "SNMP", "Modbus/TCP"}
    # the redirect to HTTPS and the CRL download are not counted as plaintext; the Basic auth page is
    assert by["HTTP"] == {"sessions_in_clear": 1, "sessions_with_credentials": 1, "sessions_upgraded_to_tls": 0,
                          "redirects_to_https": 1, "pki_downloads": 1}  # fmt: skip
    assert by["SMTP"]["sessions_upgraded_to_tls"] == 1 and by["SMTP"]["sessions_with_credentials"] == 1
    assert by["LDAP"] == {"sessions_in_clear": 2, "sessions_with_credentials": 1, "sessions_upgraded_to_tls": 1}
    assert by["SNMP"]["sessions_in_clear"] == 1  # the v3 request is not counted
    assert by["Modbus/TCP"]["sessions_with_writes"] == 1
    assert by["FTP"]["sessions_with_credentials"] == 1 and by["Telnet"]["sessions_with_credentials"] == 1
    snmp = _one(assets, "SNMP")
    assert snmp.name == "10.50.0.2:161/udp" and snmp.protocol_version == "v2c"
    found = Counter(f.rule_id for f in evaluate(assets, Policy.default()))
    assert found == {"cleartext-protocol": 7, "cleartext-credentials": 6}
    dumped = json.dumps([a.to_dict() for a in assets])
    assert not any(s in dumped for s in ("s3cret", "hunter2", "alice", "dc=example"))


def test_finding_text(tmp_path):
    assets = _scan(tmp_path, "cleartext.pcap.gz")
    found = {(f.rule_id, f.asset_name): f for f in evaluate(assets, Policy.default())}
    snmp = found[("cleartext-credentials", "10.50.0.2:161/udp")]
    assert snmp.severity == "high" and "community strings" in snmp.detail and "SNMPv3" in snmp.remediation
    ldap = found[("cleartext-protocol", "10.50.0.2:389")]
    assert "moved to TLS first" in ldap.detail and "PCI-DSS-4.0:4.2.1" in ldap.controls
    modbus = found[("cleartext-protocol", "10.50.0.2:502")]
    assert "wrote to the device" in modbus.detail and "IEC-62443-3-3" in modbus.controls


def test_detection_stays_narrow():
    assert all(openvpn.wire_reset(bytes([0x38]) + os.urandom(40), 1.8e9) is None for _ in range(2000))
    assert cleartext.kind(b"CONNECT example.test:443 HTTP/1.1\r\n", True, 3128) is None
    assert cleartext.kind(b"\x30\x05\x02\x01\x01\x42\x00", True, 8080) is None  # LDAP only on its ports
    assert cleartext.snmp_version(bytes.fromhex("3011020103")) is None  # v3
    assert cleartext.classify("220", b"QUIT\r\n", b"220 hello\r\n") is None
