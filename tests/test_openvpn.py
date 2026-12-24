"""OpenVPN configuration files and static keys, read by the files collector.

The files are laid out as OpenVPN 2.6 writes and reads them: a client profile with everything inline, a server
configuration that names its files, a legacy profile, and the static key formats of `openvpn --genkey secret` and
`--genkey tls-crypt-v2-client`. The same layout connected OpenVPN 2.6.19 client and server on a test machine.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, keyfiles
from keycensus.collectors.openvpn import looks_like_openvpn

from .conftest import source


def _cert(cn: str, key, issuer=None, issuer_key=None) -> str:
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=365)).sign(issuer_key or key, hashes.SHA256()))  # fmt: skip
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _static_v1() -> tuple[str, str]:
    raw = os.urandom(256).hex()
    lines = "\n".join(raw[i : i + 32] for i in range(0, len(raw), 32))
    return "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n" + lines + \
        "\n-----END OpenVPN Static key V1-----\n", raw  # fmt: skip


def _crypt_v2() -> tuple[str, str]:
    b64 = base64.b64encode(os.urandom(600)).decode()
    body = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return ("-----BEGIN OpenVPN tls-crypt-v2 client key-----\n" + body
            + "\n-----END OpenVPN tls-crypt-v2 client key-----\n", b64[:40])  # fmt: skip


def _profiles():
    ca_key, cl_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = _cert("Lab-VPN-CA", ca_key)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab-VPN-CA")])
    client = _cert("alice", cl_key, ca_name, ca_key)
    pem_key = cl_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()).decode()  # fmt: skip
    v2, v2_part = _crypt_v2()
    ta, ta_hex = _static_v1()
    alice = f"""client
dev tun
proto udp
remote vpn.example.test 1194
nobind
remote-cert-tls server
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-groups X25519:secp256r1
<ca>
{ca}</ca>
<cert>
{client}</cert>
<key>
{pem_key}</key>
<tls-crypt-v2>
{v2}</tls-crypt-v2>
"""
    legacy = f"""client
dev tun
remote vpn-old.example.test 1194
cipher BF-CBC
auth MD5
comp-lzo
tls-version-min 1.0
key-direction 1
<ca>
{ca}</ca>
<tls-auth>
{ta}</tls-auth>
"""
    server = """# road-warrior server
port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
tls-version-min 1.2
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-crypt-v2 v2server.key
server 10.8.0.0 255.255.255.0
keepalive 10 60
"""
    return {"alice": alice, "legacy": legacy, "server": server, "ta": ta, "pem_key": pem_key,
            "secrets": [ta_hex, v2_part, pem_key.splitlines()[1]]}  # fmt: skip


def _scan(tmp_path, p):
    home, etc = tmp_path / "home" / "alice", tmp_path / "etc" / "openvpn" / "server"
    home.mkdir(parents=True)
    etc.mkdir(parents=True)
    (home / "alice.ovpn").write_text(p["alice"])
    (home / "legacy.ovpn").write_text(p["legacy"])
    (etc / "server.conf").write_text(p["server"])
    (etc / "ta.key").write_text(p["ta"])
    for f in (home / "alice.ovpn", home / "legacy.ovpn", etc / "ta.key"):
        f.chmod(0o600)
    return build(source("vpn", "files", paths=[str(tmp_path)])).run().assets


def test_profiles_configurations_and_keys(tmp_path):
    p = _profiles()
    assets = _scan(tmp_path, p)
    tunnels = {a.name: a for a in assets if a.kind == "protocol"}
    assert set(tunnels) == {"OpenVPN alice (client)", "OpenVPN legacy (client)", "OpenVPN server (server)"}
    alice = tunnels["OpenVPN alice (client)"]
    ov = alice.extra["openvpn"]
    assert alice.protocol == "OpenVPN" and alice.key_exchange == "X25519"
    assert alice.cipher_suites == ["AES-256-GCM", "CHACHA20-POLY1305"]
    assert ov["remotes"] == ["vpn.example.test 1194"] and ov["control_channel"] == "tls-crypt-v2"
    assert ov["weak_settings"] == []
    server = tunnels["OpenVPN server (server)"]
    assert server.key_exchange is None and "default groups" in server.extra["note"]
    assert server.extra["key_exchange_library_default"] is True
    assert server.extra["openvpn"]["files"] == {"ca": "ca.crt", "cert": "server.crt", "key": "server.key",
                                                "tls-crypt-v2": "v2server.key", "dh": "none"}  # fmt: skip
    certs = {a.name for a in assets if a.kind == "certificate"}
    assert {"Lab-VPN-CA", "alice"} <= certs
    keys = [a for a in assets if a.kind == "key"]
    priv = next(k for k in keys if k.extra.get("openvpn_block") == "key")
    assert priv.algorithm == "EC" and priv.extra["in_clear"]
    statics = {k.extra["openvpn_static_key"]: k for k in keys if k.extra.get("openvpn_static_key")}
    assert set(statics) == {"tls-crypt-v2", "tls-auth"}
    assert statics["tls-auth"].algorithm == "HMAC" and statics["tls-crypt-v2"].algorithm == "AES"
    # ta.key on disk holds the same key as legacy.ovpn's inline <tls-auth>: one digest, so the copies can be matched
    tls_auth = [k for k in keys if k.extra.get("openvpn_static_key") == "tls-auth"]
    assert len(tls_auth) == 2 and len({k.extra["static_key_sha256"] for k in tls_auth}) == 1
    dumped = json.dumps([a.to_dict() for a in assets])
    assert not any(s in dumped for s in p["secrets"])


def test_findings(tmp_path):
    assets = _scan(tmp_path, _profiles())
    found = [(f.rule_id, f.asset_name) for f in evaluate(assets, Policy.default())]
    weak = next(f for f in evaluate(assets, Policy.default()) if f.rule_id == "openvpn-weak-setting")
    assert weak.asset_name == "OpenVPN legacy (client)" and weak.severity == "high"
    assert "BF-CBC" in weak.title and "auth MD5" in weak.title and "VORACLE" in weak.detail
    qv = {f.asset_name: f for f in evaluate(assets, Policy.default()) if f.rule_id == "quantum-vulnerable-key-exchange"}
    assert "tls-groups" in qv["OpenVPN alice (client)"].remediation
    assert "OpenVPN server (server)" not in qv  # no tls-groups: OpenSSL's defaults, which offer the hybrid from 3.5
    tunnel_keys = {a.name for a in assets if a.kind == "key"}
    assert not {(r, n) for r, n in found if n in tunnel_keys and r in ("key-exportable", "key-software-backed",
                                                                         "quantum-vulnerable-encryption")}  # fmt: skip


def test_hybrid_groups_and_static_key_mode():
    text = "client\ndev tun\nremote vpn.example.test\ntls-groups X25519MLKEM768:X25519\n"
    tunnel = keyfiles.parse(text.encode(), "pq.ovpn")[0]
    assert tunnel.fields["key_exchange"] == "X25519MLKEM768"
    static = "dev tun\nremote peer.example.test\nifconfig 10.9.0.1 10.9.0.2\nsecret static.key\n"
    assert looks_like_openvpn(static.encode(), "p2p.conf")
    f = keyfiles.parse(static.encode(), "p2p.conf")[0].fields
    assert f["key_exchange"] is None and any("static-key mode" in w for w in f["extra"]["openvpn"]["weak_settings"])


def test_other_files_are_left_alone():
    nginx = b"user www-data;\nworker_processes auto;\nevents {\n  worker_connections 768;\n}\n"
    assert not looks_like_openvpn(nginx, "nginx.conf")
    assert not looks_like_openvpn(b"Port 22\nPermitRootLogin no\nPasswordAuthentication no\n", "sshd_config")
    assert keyfiles.looks_like_key_material(_profiles()["alice"].encode())
    assert keyfiles.looks_like_key_material(_static_v1()[0].encode())
