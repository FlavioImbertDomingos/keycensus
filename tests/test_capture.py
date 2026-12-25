"""The `capture` source: TLS, SSH, IKEv2 and QUIC handshakes read from packet captures and Zeek logs.

The TLS sessions are real OpenSSL handshakes (Python's ssl module through memory BIOs), the QUIC ones real
aioquic connections, the IKE ones the probe talking to the fake gateway from test_ike.py; their bytes are
wrapped in TCP or UDP packets and written as pcap or pcapng. tests/integration/capture_check.sh repeats this
in CI with tcpdump on the loopback interface, OpenSSL, OpenSSH and Zeek itself.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import socket
import ssl
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, ike_probe
from keycensus.collectors import capture as cap
from keycensus.exporters import FORMATS, render_format
from keycensus.model import Inventory, utcnow

from .conftest import source
from .pcapwriter import connection, tcp, udp, write_pcap, write_pcapng

C, S = ("10.0.0.5", 51000), ("10.0.0.9", 443)


@pytest.fixture(scope="module")
def certfile(tmp_path_factory):
    d = tmp_path_factory.mktemp("cert")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "shop.example.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=200))
            .sign(key, hashes.SHA256()))  # fmt: skip
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))  # fmt: skip
    return d / "c.pem", d / "k.pem", cert


def tls_bytes(certfile, max_version=None, client_max=None, sni="shop.example.test") -> tuple[bytes, bytes]:
    """A real handshake between two OpenSSL endpoints: (client to server, server to client)."""
    cert, key, _ = certfile
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    if max_version:
        sctx.maximum_version = max_version
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname, cctx.verify_mode = False, ssl.CERT_NONE
    if client_max:
        cctx.maximum_version = client_max
    cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    cli = cctx.wrap_bio(cin, cout, server_hostname=sni)
    srv = sctx.wrap_bio(sin, sout, server_side=True)
    to_server, to_client = b"", b""
    for _ in range(10):
        for end in (cli, srv):
            try:
                end.do_handshake()
            except ssl.SSLWantReadError:
                pass
        a, b = cout.read(), sout.read()
        to_server, to_client = to_server + a, to_client + b
        sin.write(a)
        cin.write(b)
        if not a and not b:
            break
    return to_server, to_client


def scan(*paths, **opts):
    r = build(source("span", "capture", paths=[str(p) for p in paths], **opts)).run()
    return r, {a.native_id: a for a in r.assets}


def rules(assets):
    return {(f.rule_id, f.asset_name) for f in evaluate(assets, Policy.default())}


# ---------------------------------------------------------------- TLS
def test_tls13_from_a_real_handshake(tmp_path, certfile):
    cs, sc = tls_bytes(certfile)
    path = write_pcap(tmp_path / "t13.pcap", connection(C, S, cs, sc, reorder=True))
    r, by = scan(path)
    ep = by["10.0.0.9:443"]
    assert ep.protocol == "TLS" and ep.protocol_version == "TLSv1.3"
    assert ep.cipher_suites[0].startswith("TLS_AES_") or "CHACHA20" in ep.cipher_suites[0]
    hybrid = ssl.OPENSSL_VERSION_INFO >= (3, 5)  # OpenSSL 3.5 offers and prefers X25519MLKEM768
    assert ep.key_exchange == ("X25519MLKEM768" if hybrid else "x25519")
    c = ep.extra["capture"]
    assert c["sessions"] == 1 and c["clients"] == 1 and c["server_names"] == ["shop.example.test"]
    assert c["client_hellos"] == 1 and ep.extra["client_offered_tls13"] is True
    assert ep.extra["key_exchange"]["probe"] == "passive"
    assert not any(a.kind == "certificate" for a in r.assets)  # TLS 1.3 encrypts it
    assert "10.0.0.5" not in json.dumps(ep.extra)  # client addresses are counted, not kept


def test_tls12_gives_the_certificate_and_the_key_exchange(tmp_path, certfile):
    cs, sc = tls_bytes(certfile, max_version=ssl.TLSVersion.TLSv1_2)
    path = write_pcapng(tmp_path / "t12.pcapng", connection(C, S, cs, sc, mss=500))
    r, by = scan(path)
    ep = by["10.0.0.9:443"]
    assert ep.protocol_version == "TLSv1.2" and ep.cipher_suites == ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"]
    assert ep.key_exchange in ("x25519", "secp256r1")
    assert ep.extra["capture"]["server_signatures"] == {"ecdsa_secp256r1_sha256": 1}
    cert = next(a for a in r.assets if a.kind == "certificate")
    assert cert.name == "shop.example.test" and cert.algorithm == "EC" and cert.curve == "P-256"
    assert cert.fingerprint_sha256 == certfile[2].fingerprint(hashes.SHA256()).hex()
    assert cert.extra["served_by"] == ["10.0.0.9:443"]
    found = rules(r.assets)
    assert ("tls13-not-offered", "10.0.0.9:443") in found
    assert ("quantum-vulnerable-key-exchange", "10.0.0.9:443") in found


@pytest.mark.parametrize("link", ["ethernet", "sll", "raw"])
def test_link_layers_vlan_ipv6_and_gzip(tmp_path, certfile, link):
    cs, sc = tls_bytes(certfile)
    ips = connection(("2001:db8::5", 51000), ("2001:db8::9", 8443), cs, sc)
    path = write_pcap(tmp_path / "v6.pcap.gz", ips, link=link, vlan=42 if link == "ethernet" else None,
                      compress=True)  # fmt: skip
    _, by = scan(path)
    assert by["[2001:db8::9]:8443"].protocol_version == "TLSv1.3"


def test_without_the_syn_roles_come_from_the_hello(tmp_path, certfile):
    cs, sc = tls_bytes(certfile)
    # the client uses the lower port here, so the port guess is wrong; the ClientHello corrects it
    path = write_pcap(tmp_path / "mid.pcap", connection(("10.0.0.5", 80), ("10.0.0.9", 9443), cs, sc, syn=False))
    _, by = scan(path)
    assert "10.0.0.9:9443" in by and by["10.0.0.9:9443"].protocol_version == "TLSv1.3"


def _hello(version: int, cipher: int, groups: list[int], server_group: int | None = None) -> tuple[bytes, bytes]:
    """A hand-written ClientHello and ServerHello, for versions and groups no local library will make."""
    ext = struct.pack("!HHH", 0x000A, 2 + 2 * len(groups), 2 * len(groups)) + b"".join(
        struct.pack("!H", g) for g in groups)  # fmt: skip
    ch = struct.pack("!H", version) + b"\x11" * 32 + b"\x00" + struct.pack("!HH", 2, cipher) + b"\x01\x00"
    ch += struct.pack("!H", len(ext)) + ext
    sext = b""
    if server_group is not None:
        sext = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHHH", 0x0033, 4, server_group, 0)
    sh = struct.pack("!H", min(version, 0x0303)) + b"\x22" * 32 + b"\x00" + struct.pack("!HB", cipher, 0)
    sh += struct.pack("!H", len(sext)) + sext

    def rec(t: int, body: bytes) -> bytes:
        return struct.pack("!BHH", 22, 0x0301, len(body) + 4) + bytes([t]) + len(body).to_bytes(3, "big") + body

    done = struct.pack("!BHH", 22, 0x0303, 4) + b"\x0e\x00\x00\x00"
    return rec(1, ch), rec(2, sh) + (done if server_group is None else b"")


def test_old_versions_and_clients_the_server_turned_down(tmp_path):
    ips = []
    cs, sc = _hello(0x0301, 0x000A, [0x001D])  # TLS 1.0 with 3DES
    ips += connection(("10.0.0.5", 50001), ("10.0.0.20", 443), cs, sc)
    for n in range(3):  # three clients offered X25519MLKEM768; the server chose X25519 every time
        cs, sc = _hello(0x0303, 0x1301, [0x11EC, 0x001D], server_group=0x001D)
        ips += connection((f"10.0.1.{n}", 50002), ("10.0.0.21", 443), cs, sc)
    _, by = scan(write_pcap(tmp_path / "old.pcap", ips))
    old = by["10.0.0.20:443"]
    assert old.weak_versions_accepted == ["TLSv1"] and old.cipher_suites == ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
    assert old.key_exchange == "RSA"
    found = {f.rule_id: f for f in evaluate(list(by.values()), Policy.default()) if f.asset_name == "10.0.0.20:443"}
    assert {"tls-weak-protocol", "tls-weak-cipher", "tls-no-forward-secrecy"} <= set(found)
    turned_down = by["10.0.0.21:443"]
    assert turned_down.extra["capture"]["clients"] == 3
    assert turned_down.extra["capture"]["pq_offered_but_not_chosen"] == 3
    kex = next(f for f in evaluate([turned_down], Policy.default()) if f.rule_id == "quantum-vulnerable-key-exchange")
    assert "the server is the one to change" in kex.remediation


def test_some_clients_get_the_hybrid(tmp_path):
    ips = []
    cs, sc = _hello(0x0303, 0x1301, [0x11EC, 0x001D], server_group=0x11EC)
    ips += connection(("10.0.1.1", 50002), ("10.0.0.22", 443), cs, sc)
    cs, sc = _hello(0x0303, 0x1301, [0x001D], server_group=0x001D)
    ips += connection(("10.0.1.2", 50002), ("10.0.0.22", 443), cs, sc)
    _, by = scan(write_pcap(tmp_path / "mixed.pcap", ips))
    ep = by["10.0.0.22:443"]
    assert ep.key_exchange == "x25519"  # one classical session is enough for the finding
    assert ep.extra["key_exchange"]["seen"] == {"X25519MLKEM768": 1, "x25519": 1}
    kex = next(f for f in evaluate([ep], Policy.default()) if f.rule_id == "quantum-vulnerable-key-exchange")
    assert "come from clients that do not" in kex.remediation


# ---------------------------------------------------------------- SSH
def _kexinit(kex, hostkeys, ciphers, macs) -> bytes:
    lists = [kex, hostkeys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []]
    body = b"\x14" + b"\x00" * 16 + b"".join(struct.pack("!I", len(",".join(x))) + ",".join(x).encode() for x in lists)
    body += b"\x00\x00\x00\x00\x00"
    pad = 8 - (len(body) + 5) % 8 + 4
    return struct.pack("!IB", len(body) + pad + 1, pad) + body + b"\x00" * pad


def test_ssh_negotiation_follows_the_client(tmp_path):
    client = b"SSH-2.0-OpenSSH_9.9\r\n" + _kexinit(
        ["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"], ["aes256-gcm@openssh.com"], ["hmac-sha2-256"]
    )
    server = b"SSH-2.0-OpenSSH_8.4p1 Debian\r\n" + _kexinit(
        ["curve25519-sha256", "diffie-hellman-group14-sha1"], ["rsa-sha2-512", "ssh-ed25519"],
        ["aes256-gcm@openssh.com", "aes128-cbc"], ["hmac-sha2-256", "hmac-sha1"])  # fmt: skip
    path = write_pcap(tmp_path / "ssh.pcap", connection(("10.0.0.5", 50100), ("10.0.0.30", 22), client, server))
    _, by = scan(path)
    ep = by["10.0.0.30:22"]
    assert ep.protocol == "SSH" and ep.protocol_version == "2.0"
    assert ep.extra["banner"] == "SSH-2.0-OpenSSH_8.4p1 Debian"
    assert ep.key_exchange == "curve25519-sha256"  # the client's first choice the server has
    assert ep.extra["ssh_negotiated"]["host_key:ssh-ed25519"] == 1
    assert ep.extra["capture"]["pq_offered_but_not_chosen"] == 1
    assert set(ep.extra["weak_algorithms"]) >= {"diffie-hellman-group14-sha1", "aes128-cbc"}
    found = {f.rule_id for f in evaluate([ep], Policy.default())}
    assert {"ssh-weak-algorithm", "quantum-vulnerable-key-exchange"} <= found


# ---------------------------------------------------------------- IKE and QUIC
def test_ike_sa_init_on_500_and_4500(tmp_path):
    from .test_ike import CLASSICAL, HYBRID, FakeGateway

    P = ike_probe
    ips = []
    for conf, port, src in ((HYBRID, 500, "10.0.2.1"), (CLASSICAL, 4500, "10.0.2.2")):
        enc, keylen, prf, integ, group, add = conf
        offer = P.build(b"\x01" * 7 + bytes([port % 256]), [[
            (P.T_ENCR, enc, keylen), (P.T_PRF, prf, None), *([(P.T_INTEG, integ, None)] if integ else []),
            (P.T_KE, group, None), *([(6, add, None)] if add else [])]], group)  # fmt: skip
        gw = FakeGateway([conf])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(5)
            sock.sendto(offer, ("127.0.0.1", gw.port))
            reply = sock.recv(65535)
        finally:
            sock.close()
            gw.close()
        marker = b"\0\0\0\0" if port == 4500 else b""
        ips += [udp(src, port, "10.0.0.40", port, marker + offer), udp("10.0.0.40", port, src, port, marker + reply)]
    _, by = scan(write_pcap(tmp_path / "ike.pcap", ips))
    hy, cl = by["10.0.0.40:500/udp"], by["10.0.0.40:4500/udp"]
    assert hy.protocol == "IKEv2" and hy.key_exchange == "curve25519+ml-kem-768"
    assert cl.key_exchange == "ecp256" and "aes-cbc-256" in cl.cipher_suites
    assert {f.rule_id for f in evaluate([hy], Policy.default())} >= {"hybrid-key-exchange"}
    # the client offered both extensions; the fake gateway agreed only to IKE_INTERMEDIATE
    assert hy.extra["ike"]["intermediate"] is True and hy.extra["ike"]["fragmentation"] is False
    assert "ike-pq-extensions-missing" in {f.rule_id for f in evaluate([hy], Policy.default())}


def test_quic_initial_packets_from_a_real_connection(tmp_path, certfile):
    pytest.importorskip("aioquic")
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection

    cert, key, _ = certfile
    sconf = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    sconf.load_cert_chain(cert, key)
    cconf = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="shop.example.test")
    cconf.verify_mode = ssl.CERT_NONE
    client = QuicConnection(configuration=cconf)
    odcid = client.original_destination_connection_id
    server = QuicConnection(configuration=sconf, original_destination_connection_id=odcid)
    caddr, saddr = ("10.0.0.5", 52000), ("10.0.0.9", 443)
    now = 1000.0
    client.connect(saddr, now=now)
    ips = []
    for _ in range(6):
        for data, _addr in client.datagrams_to_send(now=now):
            ips.append(udp(*caddr, *saddr, data))
            server.receive_datagram(data, caddr, now=now)
        for data, _addr in server.datagrams_to_send(now=now):
            ips.append(udp(*saddr, *caddr, data))
            client.receive_datagram(data, saddr, now=now)
        now += 0.01
    cs, sc = tls_bytes(certfile)  # and TLS on TCP 443, so the two can be compared
    ips += connection(C, S, cs, sc)
    _, by = scan(write_pcap(tmp_path / "h3.pcap", ips))
    q = by["10.0.0.9:443/udp"]
    assert q.protocol == "QUIC" and q.protocol_version == "TLSv1.3" and q.key_exchange
    assert q.extra["capture"]["server_names"] == ["shop.example.test"]
    assert q.extra["tcp_key_exchange"] == by["10.0.0.9:443"].key_exchange


# ---------------------------------------------------------------- Zeek
def zeek_tsv(path: str, fields: list[str], rows: list[list[str]]) -> str:
    """A Zeek log in its default TSV form."""
    head = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", f"#path\t{path}",
            "#fields\t" + "\t".join(fields), "#types\t" + "\t".join("string" for _ in fields)]  # fmt: skip
    return "\n".join(head + ["\t".join(r) for r in rows] + ["#close\t2026-12-24-09-00-00"]) + "\n"


SSL_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "version",
    "cipher",
    "curve",
    "server_name",
    "resumed",
    "next_protocol",
    "established",
    "cert_chain_fuids",
    "client_cert_chain_fuids",
]
X509_FIELDS = [
    "ts",
    "id",
    "certificate.version",
    "certificate.serial",
    "certificate.subject",
    "certificate.issuer",
    "certificate.not_valid_before",
    "certificate.not_valid_after",
    "certificate.key_alg",
    "certificate.sig_alg",
    "certificate.key_type",
    "certificate.key_length",
    "certificate.exponent",
    "certificate.curve",
    "san.dns",
    "basic_constraints.ca",
    "basic_constraints.path_len",
]
ZEEK_SSL_TSV = zeek_tsv("ssl", SSL_FIELDS, [
    ["1798128000.1", "Ca1", "10.0.0.5", "50000", "10.0.0.50", "443", "TLSv12", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
     "secp256r1", "legacy.example.test", "F", "-", "T", "Fa1,Fa2", "(empty)"],
    ["1798128001.2", "Ca2", "10.0.0.6", "50001", "10.0.0.50", "443", "TLSv10", "TLS_RSA_WITH_AES_128_CBC_SHA", "-",
     "legacy.example.test", "F", "-", "T", "Fa1,Fa2", "(empty)"],
    ["1798128002.3", "Ca3", "10.0.0.7", "50002", "10.0.0.51", "443", "TLSv13", "TLS_AES_128_GCM_SHA256",
     "unknown-4588", "new.example.test", "F", "h2", "T", "(empty)", "(empty)"],
])  # fmt: skip
ZEEK_X509_TSV = zeek_tsv("x509", X509_FIELDS, [
    ["1798128000.1", "Fa1", "3", "0A1B", "CN=legacy.example.test,O=Example", "CN=Example CA,O=Example",
     "1767225600.0", "1830297600.0", "rsaEncryption", "sha1WithRSAEncryption", "rsa", "1024", "65537", "-",
     "legacy.example.test", "F", "-"],
    ["1798128000.1", "Fa2", "3", "01", "CN=Example CA,O=Example", "CN=Example CA,O=Example", "1735689600.0",
     "2051222400.0", "rsaEncryption", "sha256WithRSAEncryption", "rsa", "4096", "65537", "-", "(empty)", "T", "-"],
])  # fmt: skip


def test_zeek_tsv_logs_with_file_ids(tmp_path):
    (tmp_path / "ssl.log").write_text(ZEEK_SSL_TSV)
    (tmp_path / "x509.09:00:00-10:00:00.log.gz").write_bytes(gzip.compress(ZEEK_X509_TSV.encode()))
    r, by = scan(tmp_path)
    legacy = by["10.0.0.50:443"]
    assert legacy.extra["capture"]["sessions"] == 2 and legacy.weak_versions_accepted == ["TLSv1"]
    assert legacy.key_exchange in ("RSA", "secp256r1")
    assert legacy.extra["key_exchange"]["seen"] == {"secp256r1": 1, "RSA": 1}
    assert by["10.0.0.51:443"].key_exchange == "X25519MLKEM768"  # Zeek names 0x11EC "unknown-4588"
    leaf = next(a for a in r.assets if a.kind == "certificate" and a.name == "legacy.example.test")
    assert leaf.key_size == 1024 and leaf.signature_hash == "SHA1" and leaf.extra["served_by"] == ["10.0.0.50:443"]
    found = rules(r.assets)
    assert ("tls-weak-protocol", "10.0.0.50:443") in found
    assert {("weak-key-size", "legacy.example.test"), ("deprecated-signature-hash", "legacy.example.test")} <= found


def test_zeek_json_logs_with_fingerprints_ssh_and_quic(tmp_path):
    fp = "ab" * 32
    rows = {
        "ssl.log": [{"ts": 1798128000.5, "uid": "Cq1", "id.orig_h": "10.0.0.5", "id.orig_p": 53000,
                     "id.resp_h": "10.0.0.60", "id.resp_p": 443, "version": "TLSv13",
                     "cipher": "TLS_AES_128_GCM_SHA256", "curve": "x25519", "server_name": "h3.example.test",
                     "established": True, "cert_chain_fps": [fp]}],
        "quic.log": [{"ts": 1798128000.5, "uid": "Cq1", "id.orig_h": "10.0.0.5", "id.orig_p": 53000,
                      "id.resp_h": "10.0.0.60", "id.resp_p": 443, "version": "1", "server_name": "h3.example.test"}],
        "x509.log": [{"ts": 1798128000.5, "fingerprint": fp, "certificate.subject": "CN=h3.example.test",
                      "certificate.issuer": "CN=Example CA", "certificate.not_valid_before": 1767225600.0,
                      "certificate.not_valid_after": 1830297600.0, "certificate.key_type": "ecdsa",
                      "certificate.key_length": 256, "certificate.curve": "prime256v1",
                      "certificate.sig_alg": "ecdsa-with-SHA256", "san.dns": ["h3.example.test"]}],
        "ssh.log": [{"ts": 1798128001.0, "uid": "Cs1", "id.orig_h": "10.0.0.5", "id.orig_p": 53001,
                     "id.resp_h": "10.0.0.61", "id.resp_p": 22, "version": 2, "client": "SSH-2.0-OpenSSH_9.9",
                     "server": "SSH-2.0-OpenSSH_10.0", "cipher_alg": "chacha20-poly1305@openssh.com",
                     "mac_alg": "umac-64-etm@openssh.com", "kex_alg": "mlkem768x25519-sha256",
                     "host_key_alg": "ssh-ed25519"}],
    }  # fmt: skip
    for name, rs in rows.items():
        (tmp_path / name).write_text("\n".join(json.dumps(r) for r in rs) + "\n")
    r, by = scan(tmp_path)
    q = by["10.0.0.60:443/udp"]
    assert q.protocol == "QUIC" and q.key_exchange == "x25519"
    cert = next(a for a in r.assets if a.kind == "certificate")
    assert cert.fingerprint_sha256 == fp and cert.curve == "P-256" and cert.extra["served_by"] == ["10.0.0.60:443/udp"]
    ssh = by["10.0.0.61:22"]
    assert ssh.extra["banner"] == "SSH-2.0-OpenSSH_10.0" and ssh.key_exchange == "mlkem768x25519-sha256"
    assert ssh.extra["capture"]["first_seen"].startswith("2026-12-2")


# ---------------------------------------------------------------- the source
def test_bad_files_are_gaps_and_every_output_renders(tmp_path, certfile):
    (tmp_path / "broken.pcap").write_bytes(b"not a capture")
    (tmp_path / "ssl.log").write_text("hello\n")
    cs, sc = tls_bytes(certfile, max_version=ssl.TLSVersion.TLSv1_2)
    write_pcap(tmp_path / "good.pcap", connection(C, S, cs, sc))
    r, _ = scan(tmp_path, tmp_path / "missing")
    cov = r.coverage.to_dict()["scopes"]["files"]
    assert cov["expected"] == 4 and cov["scanned"] == 1 and len(cov["gaps"]) == 3
    inv = Inventory(generated_at=utcnow(), sources=[r])
    inv.findings = evaluate(inv.assets, Policy.default())
    for fmt in FORMATS:
        assert render_format(fmt, inv)


def test_max_packets_stops_early(tmp_path, certfile):
    cs, sc = tls_bytes(certfile)
    path = write_pcap(tmp_path / "big.pcap", connection(C, S, cs, sc) + connection(("10.0.0.6", 1), S, cs, sc))
    r, by = scan(path, max_packets=3)
    assert by == {} and r.coverage.to_dict()["scopes"]["files"]["scanned"] == 1


def test_handshake_parsers_reject_garbage():
    assert cap.looks_like_tls(b"\x16\x03\x01\x00\x10\x01") and not cap.looks_like_tls(b"GET / HTTP/1.1")
    assert cap.handshake_messages(b"\x16\x03\x03\xff\xff")[0] == []
    assert cap._ssh_packets(b"SSH-2.0-x\r\n\xff\xff\xff\xff") == ("SSH-2.0-x", None)
    assert tcp("10.0.0.1", 1, "10.0.0.2", 2, 0, 0x02)  # the writer itself


def test_tls_on_the_ot_ports_is_named(tmp_path, certfile):
    c, s = tls_bytes(certfile)
    ips = connection(("10.30.0.9", 41000), ("10.30.0.1", 802), c, s) + connection(
        ("10.30.0.9", 41001), ("10.30.0.2", 19999), c, s
    )
    write_pcap(tmp_path / "ot-tls.pcap", ips)
    apps = {a.name: a.extra.get("application") for a in scan(tmp_path)[0].assets if a.protocol == "TLS"}
    assert apps == {"10.30.0.1:802": "Modbus/TCP Security", "10.30.0.2:19999": "DNP3 over TLS (IEC 62351-3)"}
