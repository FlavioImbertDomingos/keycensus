"""Private key exposure: copies of one key, key files every account can read, keys with no passphrase."""

import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, pem_files

from .conftest import make_asset, source


def _pem(key, password: bytes | None = None) -> bytes:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def _scan(*sources):
    assets = []
    for s in sources:
        r = build(s).run()
        assert r.error is None, r.error
        assets += r.assets
    return assets, evaluate(assets, Policy.default())


def _rules(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def test_one_private_key_in_three_places_is_flagged_on_every_copy(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    for d in ("a", "b", "c"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "tls.key").write_bytes(_pem(key))
    (tmp_path / "a" / "other.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    (tmp_path / "a" / "tls.pub").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))  # fmt: skip
    _, findings = _scan(source("host-a", "files", paths=[str(tmp_path / "a")]),
                        source("host-b", "files", paths=[str(tmp_path / "b"), str(tmp_path / "c")]))  # fmt: skip
    copied = _rules(findings, "private-key-copied")
    assert len(copied) == 3  # the public key and the unrelated key are not copies
    assert {f.source for f in copied} == {"host-a", "host-b"}
    assert all(f.title == "Private key is stored in 3 places" for f in copied)
    a = next(f for f in copied if f.source == "host-a")
    assert "also in 2 other places" in a.detail and str(tmp_path / "b" / "tls.key") in a.detail
    assert "PCI-DSS-4.0:3.6.1.4" in a.controls and a.severity == "medium"


def test_an_encrypted_copy_cannot_be_matched_and_one_place_is_not_a_copy(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "plain.key").write_bytes(_pem(key))
    (tmp_path / "locked.key").write_bytes(_pem(key, b"s3cret-not-well-known"))
    _, findings = _scan(source("h", "files", paths=[str(tmp_path)]))
    assert _rules(findings, "private-key-copied") == []


def test_a_copy_outside_an_hsm_says_it_undoes_the_hsm(tmp_path):
    hsm = make_asset(source="luna", source_type="pkcs11", key_type="private-key", public_key_sha256="ab" * 32,
                     hardware_backed=True, native_id="h1", location="slot 0")  # fmt: skip
    disk = make_asset(source="web", source_type="files", key_type="private-key", public_key_sha256="ab" * 32,
                      hardware_backed=False, native_id="/etc/k.pem", location="/etc/k.pem")  # fmt: skip
    findings = _rules(evaluate([hsm, disk], Policy.default()), "private-key-copied")
    on_disk = next(f for f in findings if f.source == "web")
    assert "same key is in hardware (luna)" in on_disk.detail
    assert "hardware (luna)" not in next(f for f in findings if f.source == "luna").detail


def test_rule_can_be_turned_off(tmp_path):
    a = make_asset(source="x", key_type="private-key", public_key_sha256="cd" * 32, native_id="1", location="p1")
    b = make_asset(source="y", key_type="private-key", public_key_sha256="cd" * 32, native_id="2", location="p2")
    p = Policy.default()
    p.rules["private-key-copied"] = {"enabled": False}
    assert _rules(evaluate([a, b], p), "private-key-copied") == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_world_readable_needs_the_file_and_every_directory_above_it(tmp_path, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    d = tmp_path / "etc"
    d.mkdir()
    (d / "open.key").write_bytes(_pem(key))
    os.chmod(d / "open.key", 0o644)
    (d / "closed.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    os.chmod(d / "closed.key", 0o600)

    monkeypatch.setattr(pem_files, "_others_can_enter", lambda directory, cache: True)
    assets, findings = _scan(source("h", "files", paths=[str(d)]))
    hits = _rules(findings, "private-key-world-readable")
    assert [f.asset_name for f in hits] == ["open.key"]
    assert "mode 0644" in hits[0].detail and "stored in the clear" in hits[0].detail
    assert hits[0].severity == "high" and "chmod 600" in hits[0].remediation
    by_name = {a.name: a for a in assets}
    assert by_name["closed.key"].extra["file_mode"] == "0600"
    assert by_name["closed.key"].extra["readable_by_others"] is False

    # a 0644 file inside a directory other accounts cannot enter is not readable by them
    monkeypatch.undo()
    os.chmod(d, 0o700)
    _, findings = _scan(source("h", "files", paths=[str(d)]))
    assert _rules(findings, "private-key-world-readable") == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_others_can_enter_walks_up_and_caches(tmp_path):
    d = tmp_path / "x" / "y"
    d.mkdir(parents=True)
    os.chmod(tmp_path / "x", 0o700)
    cache = {}
    assert pem_files._others_can_enter(d, cache) is False
    assert cache[d] is False and cache[tmp_path / "x"] is False


def test_no_passphrase_only_where_user_tools_can_read_it(tmp_path, monkeypatch):
    srv = tmp_path / "srv"
    repo = tmp_path / "repo"
    home = tmp_path / "home" / "alice"
    for d in (srv, repo / ".git", repo / "deploy", home / "certs"):
        d.mkdir(parents=True)
    (srv / "server.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    (repo / "deploy" / "tls.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    (home / "certs" / "client.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1())))
    (home / "certs" / "locked.key").write_bytes(_pem(ec.generate_private_key(ec.SECP256R1()), b"x9-not-known"))
    monkeypatch.setattr(pem_files, "HOME_ROOTS", (str(tmp_path / "home") + "/",))
    _, findings = _scan(source("h", "files", paths=[str(tmp_path)]))
    hits = {f.asset_name: f for f in _rules(findings, "private-key-no-passphrase")}
    assert set(hits) == {"tls.key", "client.key"}  # not the server key in a system folder, not the encrypted one
    assert hits["tls.key"].title == "Private key with no passphrase in a git working tree"
    assert str(repo) in hits["tls.key"].detail and "git add" in hits["tls.key"].detail
    assert "Move it out of the working tree" in hits["tls.key"].remediation
    assert hits["client.key"].title == "Private key with no passphrase in a home directory"
    assert "AI coding agents" in hits["client.key"].detail


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_ssh_user_key_without_passphrase_and_a_protected_one(tmp_path):
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh / "id_ed25519")], check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "a passphrase", "-f", str(ssh / "id_work")],
                   check=True)  # fmt: skip
    assets, findings = _scan(source("laptop", "files", paths=[str(ssh)], patterns=["id_*"]))
    hits = _rules(findings, "private-key-no-passphrase")
    assert [f.asset_name for f in hits] == ["id_ed25519"]
    protected = next(a for a in assets if a.name == "id_work" and a.key_type == "private-key")
    assert "in_clear" not in protected.extra


def test_keys_from_other_sources_are_left_to_their_own_rules():
    k8s = make_asset(source="c", source_type="kubernetes", key_type="private-key",
                     extra={"in_clear": True, "readable_by_others": True, "under_home": True})  # fmt: skip
    rules = {f.rule_id for f in evaluate([k8s], Policy.default())}
    assert not rules & {"private-key-world-readable", "private-key-no-passphrase"}
