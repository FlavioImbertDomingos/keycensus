"""WireGuard configuration files, read by the files collector."""

from __future__ import annotations

import base64
import json
import os

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from keycensus.analysis.cnsa import CNSA2, status
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, keyfiles
from keycensus.collectors.wireguard import looks_like_wireguard

from .conftest import source


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _key():
    k = x25519.X25519PrivateKey.generate()
    priv = _b64(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    pub = _b64(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    return priv, pub


def _conf(psk_on_all=False):
    priv, pub = _key()
    psk1, psk2 = _b64(os.urandom(32)), _b64(os.urandom(32))
    text = f"""[Interface]
PrivateKey = {priv}   # never kept
Address = 10.8.0.1/24, fd00::1/64
ListenPort = 51820

[Peer]
# laptop
PublicKey = {_key()[1]}
PresharedKey = {psk1}
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = {_key()[1]}
{"PresharedKey = " + psk2 if psk_on_all else ""}
Endpoint = vpn.example.com:51820
AllowedIPs = 10.8.0.3/32, 192.168.10.0/24
PersistentKeepalive = 25
"""
    return text, priv, pub, (psk1, psk2)


def _scan(tmp_path, text, name="wg0.conf"):
    d = tmp_path / "etc" / "wireguard"
    d.mkdir(parents=True)
    (d / name).write_text(text)
    (d / name).chmod(0o600)
    return build(source("vpn", "files", paths=[str(tmp_path)])).run().assets


def test_tunnel_peers_and_the_interface_key(tmp_path):
    text, priv, pub, psks = _conf()
    assets = _scan(tmp_path, text)
    tunnel = next(a for a in assets if a.kind == "protocol")
    key = next(a for a in assets if a.kind == "key")
    wg = tunnel.extra["wireguard"]
    assert tunnel.protocol == "WireGuard" and tunnel.key_exchange == "x25519" and tunnel.name == "WireGuard wg0"
    assert wg["public_key"] == pub and wg["listen_port"] == "51820"
    assert wg["addresses"] == ["10.8.0.1/24", "fd00::1/64"]
    assert wg["peers"] == 2 and wg["peers_with_preshared_key"] == 1
    assert wg["peer_list"][1]["endpoint"] == "vpn.example.com:51820"
    assert wg["peer_list"][1]["allowed_ips"] == ["10.8.0.3/32", "192.168.10.0/24"]
    assert key.algorithm == "X25519" and key.key_type == "private-key" and key.extra["in_clear"]
    assert key.extra["file_mode"] == "0600"
    dumped = json.dumps([a.to_dict() for a in assets])
    assert priv not in dumped and not any(p in dumped for p in psks)


def test_findings_name_the_preshared_key(tmp_path):
    text, *_ = _conf()
    found = {f.rule_id: f for f in evaluate(_scan(tmp_path, text), Policy.default())}
    f = found["quantum-vulnerable-key-exchange"]
    assert "WireGuard" in f.title and "PresharedKey" in f.remediation and "Rosenpass" in f.remediation


def test_every_peer_with_a_preshared_key_changes_the_advice(tmp_path):
    text, *_ = _conf(psk_on_all=True)
    found = {f.rule_id: f for f in evaluate(_scan(tmp_path, text), Policy.default())}
    assert found["quantum-vulnerable-key-exchange"].remediation.startswith("Every peer already has")


def test_not_cnsa(tmp_path):
    text, *_ = _conf()
    tunnel = next(a for a in _scan(tmp_path, text) if a.kind == "protocol")
    state, issues, move = status(tunnel)
    assert state != CNSA2 and "IKEv2" in move


def test_other_ini_files_are_left_alone():
    assert not looks_like_wireguard(b"[Interface]\nname = eth0\n")
    assert keyfiles.parse(b"[Peer]\nPublicKey = abc\n", "wg1.conf") == []


def test_found_in_secrets_and_repositories_too():
    text, *_ = _conf()
    assert keyfiles.looks_like_key_material(text.encode())


def test_the_interface_key_gets_only_the_file_checks(tmp_path):
    text, *_ = _conf()
    assets = _scan(tmp_path, text)
    key = next(a for a in assets if a.kind == "key")
    key.extra.update(readable_by_others=True, under_home=True, file_mode="0644")  # as if in ~/wg0.conf, mode 644
    on_key = {f.rule_id for f in evaluate([key], Policy.default())}
    assert {"private-key-world-readable", "private-key-no-passphrase"} <= on_key
    assert not on_key & {"quantum-vulnerable-encryption", "key-exportable", "key-software-backed"}
    tunnel = [a for a in assets if a.kind == "protocol"]
    assert "quantum-vulnerable-key-exchange" in {f.rule_id for f in evaluate(tunnel, Policy.default())}
