"""0.24.0: offline scans, --redact-paths, and Ed25519 + ML-DSA-65 signatures."""

import json
import os
import socket

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from keycensus import offline, redact, signing
from keycensus.cli import main
from keycensus.config import Config

from .conftest import source


def _key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())  # fmt: skip


# ======================================================================== offline
def test_offline_allows_only_local_sources():
    cfg = Config(sources=[
        source("disk", "files", paths=["/etc/ssl"]),
        source("src", "code", paths=["/src"]),
        source("v-file", "voltage", file="/x.csv"),
        source("v-url", "voltage", url="https://v.example"),
        source("ca", "adcs", exports=["/e.csv"]),
        source("ad", "adcs", ldap_url="ldaps://dc", exports=["/e.csv"]),
        source("hsm", "pkcs11", library="/usr/lib/libCryptoki2.so"),
        source("web", "tls", endpoints=["a:443"]),
        source("ks", "files", paths=["/k"], keystore_passwords=[{"password_vault": "secret/data/x#p"}]),
    ], signing={"private_key_aws_secret": "arn:x", "timestamp": {"urls": ["http://tsa"]}})  # fmt: skip
    probs = offline.problems(cfg)
    joined = "\n".join(probs)
    for local in ("disk", "src", "v-file", "ca"):
        assert not any(p.startswith(f"source {local}:") for p in probs), local
    assert "source v-url: voltage reads its export over HTTP" in joined
    assert "source ad: adcs with ldap_url" in joined
    assert "source hsm: type pkcs11 talks to a server" in joined
    assert "source web: type tls" in joined
    assert "source ks: keystore_passwords.0.password_vault reads a secret store" in joined
    assert "signing: private_key_aws_secret" in joined and "signing.timestamp" in joined
    assert len(probs) == 7


def test_guard_refuses_ip_connections_and_dns_and_restores_them():
    real = socket.getaddrinfo
    with offline.Guard() as g:
        with pytest.raises(offline.OfflineError, match="DNS lookup of example.com"):
            socket.getaddrinfo("example.com", 443)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with pytest.raises(OSError, match="refused a network connection"):
            s.connect(("192.0.2.1", 443))
        s.close()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with pytest.raises(offline.OfflineError):
            u.sendto(b"x", ("192.0.2.1", 53))
        u.close()
        if hasattr(socket, "AF_UNIX"):
            a, b = socket.socketpair()  # local sockets still work
            a.sendall(b"ok")
            assert b.recv(2) == b"ok"
            a.close()
            b.close()
    assert len(g.refused) == 3
    assert socket.getaddrinfo is real


def test_scan_offline_refuses_a_network_config_and_runs_a_local_one(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "a.key").write_bytes(_key_pem())
    (tmp_path / "net.yml").write_text("sources:\n  - {name: web, type: tls, endpoints: ['192.0.2.1:443']}\n")
    r = CliRunner().invoke(main, ["scan", "--offline", "-c", "net.yml", "-o", "out"])
    assert r.exit_code != 0 and "cannot scan offline" in r.output and "type tls" in r.output
    (tmp_path / "k.yml").write_text(f"sources:\n  - {{name: disk, type: files, paths: [{tmp_path / 'certs'}]}}\n")
    r = CliRunner().invoke(main, ["scan", "--offline", "-c", "k.yml", "-o", "out", "-f", "json"])
    assert r.exit_code == 0, r.output
    assert "offline: no network connection or DNS lookup was attempted" in r.output


# ======================================================================== redaction
def test_redact_paths_everywhere_and_keeps_the_baseline_usable(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(redact.KEY_ENV, raising=False)
    d = tmp_path / "srv" / "payments & co"
    d.mkdir(parents=True)
    (d / "tls.key").write_bytes(_key_pem())
    (d / "copy.key").write_bytes((d / "tls.key").read_bytes())
    (tmp_path / "k.yml").write_text(f"sources:\n  - {{name: disk, type: files, paths: ['{d}']}}\n")
    args = ["scan", "-c", "k.yml", "-o", "out", "--redact-paths", "--redact-map", "map.json",
            "-f", "json", "-f", "cbom", "-f", "csv", "-f", "html", "-f", "sarif"]  # fmt: skip
    r = CliRunner().invoke(main, args)
    assert r.exit_code == 0, r.output
    assert "redacted" in r.output
    for f in (tmp_path / "out").iterdir():
        text = f.read_text()
        assert str(tmp_path) not in text and "payments &amp; co" not in text and "payments & co" not in text, f
    inv = json.loads((tmp_path / "out" / "inventory.json").read_text())
    sur = redact.surrogate(str(d / "tls.key"))
    assert any(a["location"] == sur for a in inv["assets"])
    copied = [f for f in inv["findings"] if f["rule_id"] == "private-key-copied"]
    assert copied and all("path:" in f["detail"] for f in copied)
    mapping = json.loads((tmp_path / "map.json").read_text())
    assert mapping[sur] == str(d / "tls.key")
    if os.name != "nt":
        assert oct(os.stat(tmp_path / "map.json").st_mode & 0o777) == "0o600"

    # the same paths give the same surrogates next time, and the redacted inventory works as a baseline
    r = CliRunner().invoke(main, [*args[:4], "out2", *args[5:], "--baseline", "out/inventory.json"])
    assert r.exit_code == 0, r.output
    inv2 = json.loads((tmp_path / "out2" / "inventory.json").read_text())
    assert {a["location"] for a in inv2["assets"]} == {a["location"] for a in inv["assets"]}
    assert json.loads((tmp_path / "out2" / "diff.json").read_text())["summary"]["assets_added"] == 0
    assert str(tmp_path) not in (tmp_path / "out2" / "diff.md").read_text()


def test_redaction_key_makes_an_hmac(monkeypatch):
    plain = redact.surrogate("/etc/ssl/private/server.key")
    keyed = redact.surrogate("/etc/ssl/private/server.key", b"site secret")
    assert plain != keyed and plain.startswith("path:") and len(keyed) == 21
    monkeypatch.setenv(redact.KEY_ENV, "site secret")
    assert redact.surrogate("/etc/ssl/private/server.key", redact.key_from_env()) == keyed


def test_redact_map_needs_redact_paths(tmp_path):
    (tmp_path / "k.yml").write_text(f"sources:\n  - {{name: d, type: files, paths: [{tmp_path}]}}\n")
    r = CliRunner().invoke(main, ["scan", "-c", str(tmp_path / "k.yml"), "--redact-map", str(tmp_path / "m")])
    assert r.exit_code != 0 and "--redact-map needs --redact-paths" in r.output


# ======================================================================== signatures
@pytest.fixture
def signed_scan(tmp_path, cert_dir, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def run(alg="both", out="out"):
        prefix = f"sk-{alg}"
        if not (tmp_path / f"{prefix}.pem").exists():
            assert CliRunner().invoke(main, ["keygen", "--out", prefix, "--algorithm", alg]).exit_code == 0
        (tmp_path / "k.yml").write_text(
            f"sources:\n  - {{name: certs, type: pem, paths: [{cert_dir}]}}\n"
            f"signing: {{private_key_file: {prefix}.pem}}\n"
        )
        r = CliRunner().invoke(main, ["scan", "-c", "k.yml", "-o", out])
        assert "signed" in r.output, r.output
        return prefix

    return run


def verify(*args):
    return CliRunner().invoke(main, ["verify", *args])


def test_keygen_writes_both_keys_and_scan_signs_with_both(signed_scan, tmp_path):
    prefix = signed_scan()
    keys = signing.load_private_key({"private_key_file": f"{prefix}.pem"})
    assert set(keys.keys) == {"ed25519", "ml-dsa-65"}
    assert isinstance(keys.keys["ml-dsa-65"], MLDSA65PrivateKey)
    assert (tmp_path / f"{prefix}.pub.pem").read_text().count("BEGIN PUBLIC KEY") == 2
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert set(manifest["keys"]) == {"ed25519", "ml-dsa-65"} and manifest["key"] == manifest["keys"]["ed25519"]
    assert (tmp_path / "out" / "manifest.json.mldsa.sig").exists()
    r = verify("out", "--public-key", f"{prefix}.pub.pem", "--require-ml-dsa")
    assert r.exit_code == 0, r.output
    assert "Ed25519 signature ok" in r.output and "ML-DSA-65 signature ok" in r.output


def test_a_bad_post_quantum_signature_fails_even_when_ed25519_is_fine(signed_scan, tmp_path):
    prefix = signed_scan()
    other = MLDSA65PrivateKey.generate().sign((tmp_path / "out" / "manifest.json").read_bytes())
    (tmp_path / "out" / "manifest.json.mldsa.sig").write_bytes(signing.base64.b64encode(other) + b"\n")
    r = verify("out", "--public-key", f"{prefix}.pub.pem")
    assert r.exit_code == 1 and "ML-DSA-65 signature INVALID" in r.output
    (tmp_path / "out" / "manifest.json.mldsa.sig").unlink()
    r = verify("out", "--public-key", f"{prefix}.pub.pem")
    assert r.exit_code == 1 and "missing manifest.json.mldsa.sig" in r.output


def test_ed25519_only_public_key_still_verifies_and_says_what_it_skipped(signed_scan, tmp_path):
    prefix = signed_scan()
    pem = (tmp_path / f"{prefix}.pub.pem").read_bytes()
    first = pem[: pem.index(b"-----END PUBLIC KEY-----") + len(b"-----END PUBLIC KEY-----\n")]
    (tmp_path / "ed.pub.pem").write_bytes(first)
    r = verify("out", "--public-key", "ed.pub.pem")
    assert r.exit_code == 0 and "ML-DSA-65 signature present, not checked" in r.output
    r = verify("out", "--public-key", "ed.pub.pem", "--require-ml-dsa")
    assert r.exit_code == 1 and "ML-DSA-65 signature was required" in r.output


def test_single_algorithm_keys_and_old_ed25519_keys_work(signed_scan, tmp_path):
    prefix = signed_scan("ml-dsa-65", "out-pq")
    manifest = json.loads((tmp_path / "out-pq" / "manifest.json").read_text())
    assert list(manifest["keys"]) == ["ml-dsa-65"] and not (tmp_path / "out-pq" / "manifest.json.sig").exists()
    assert verify("out-pq", "--public-key", f"{prefix}.pub.pem", "--require-ml-dsa").exit_code == 0

    # a key made by keycensus before 0.24: one Ed25519 PEM block
    legacy = Ed25519PrivateKey.generate()
    (tmp_path / "old.pem").write_bytes(legacy.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))  # fmt: skip
    (tmp_path / "old.pub.pem").write_bytes(legacy.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))  # fmt: skip
    (tmp_path / "k.yml").write_text((tmp_path / "k.yml").read_text().replace(f"{prefix}.pem", "old.pem"))
    CliRunner().invoke(main, ["scan", "-c", "k.yml", "-o", "out-old"])
    assert verify("out-old", "--public-key", "old.pub.pem").exit_code == 0
    assert not (tmp_path / "out-old" / "manifest.json.mldsa.sig").exists()


def test_manifest_from_before_0_24_still_verifies(tmp_path):
    key = Ed25519PrivateKey.generate()
    out = tmp_path / "out"
    out.mkdir()
    (out / "inventory.json").write_text("{}")
    manifest = {"tool": "keycensus", "version": "0.23.0", "key": signing.fingerprint(key.public_key()),
                "files": {"inventory.json": signing.hashlib.sha256(b"{}").hexdigest()}}  # fmt: skip
    body = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (out / "manifest.json").write_bytes(body)
    (out / "manifest.json.sig").write_bytes(signing.base64.b64encode(key.sign(body)) + b"\n")
    ok, lines = signing.verify_dir(out, key.public_key())
    assert ok, lines


def test_signing_key_file_with_two_keys_of_one_kind_is_refused(tmp_path):
    two = b"".join(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM,
                   serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) for _ in range(2))  # fmt: skip
    (tmp_path / "two.pem").write_bytes(two)
    with pytest.raises(signing.SigningError, match="two Ed25519 keys"):
        signing.load_private_key({"private_key_file": str(tmp_path / "two.pem")})
