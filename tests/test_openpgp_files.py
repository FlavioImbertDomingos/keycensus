"""OpenPGP key files on disk: armored and binary exports, keyrings, GnuPG keyboxes and exported secret keys.

Keys are made with GnuPG where it is installed (as NCCoE SP 1800-38B's keystore tests C.3 and C.4 do with
their data set); the packet-level tests below need nothing but Python."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, keyfiles, openpgp

from .conftest import source

HAS_GPG = shutil.which("gpg") is not None


@pytest.fixture(scope="module")
def ring():
    """A GnuPG home under /tmp (gpg-agent's socket path must stay short on macOS) with four keys."""
    if not HAS_GPG:
        pytest.skip("GnuPG is not installed")
    home = Path(tempfile.mkdtemp(prefix="kc-pgp-", dir="/tmp" if os.path.isdir("/tmp") else None))
    home.chmod(0o700)
    env = {**os.environ, "GNUPGHOME": str(home)}

    def gpg(*args, passphrase=""):
        res = subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", passphrase, *args],
                             env=env, capture_output=True, check=False)  # fmt: skip
        if res.returncode != 0:
            pytest.skip(f"this GnuPG cannot make test keys: {res.stderr.decode(errors='replace')[-300:]}")
        return res.stdout

    gpg("--quick-gen-key", "Alice <alice@example.com>", "rsa3072", "default", "2y")
    alice = gpg("--list-keys", "--with-colons", "alice@example.com").decode()
    fp = next(ln.split(":")[9] for ln in alice.splitlines() if ln.startswith("fpr"))
    gpg("--quick-add-key", fp, "cv25519", "encr", "1y")
    gpg("--quick-gen-key", "Bob <bob@example.com>", "ed25519", "sign", "never")
    gpg("--quick-gen-key", "Carol <carol@example.com>", "nistp256", "default", "never", passphrase="secret")
    out = {
        "armored": gpg("--armor", "--export"),
        "binary": gpg("--export"),
        "bob_secret": gpg("--armor", "--export-secret-keys", "bob@example.com"),
        "carol_secret": gpg("--armor", "--export-secret-keys", "carol@example.com", passphrase="secret"),
        "kbx": (home / "pubring.kbx").read_bytes() if (home / "pubring.kbx").exists() else None,
    }
    yield out
    subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, capture_output=True, check=False)
    shutil.rmtree(home, ignore_errors=True)


def _keys(data):
    return {(k.key.algorithm, k.subkey): k for k in openpgp.read_keyring(data)}


def test_export_primary_keys_subkeys_flags_and_expiry(ring):
    for data in (ring["armored"], ring["binary"]):
        keys = _keys(data)
        alice, sub = keys[("RSA", False)], keys[("X25519", True)]
        assert alice.key.key_size == 3072 and alice.flags == "CS" and alice.user_ids == ["Alice <alice@example.com>"]
        assert alice.expires and alice.expires > alice.key.created
        assert sub.flags == "E" and sub.primary_fingerprint == alice.key.fingerprint and sub.expires
        assert keys[("Ed25519", False)].expires is None
        assert keys[("EC", False)].key.curve == "P-256"


def test_keybox(ring):
    if ring["kbx"] is None:
        pytest.skip("this GnuPG keeps a pubring.gpg, not a keybox")
    assert {(k.key.algorithm, k.subkey) for k in openpgp.read_keyring(ring["kbx"])} >= {
        ("RSA", False),
        ("X25519", True),
        ("Ed25519", False),
        ("EC", False),
    }


def test_secret_keys_say_only_whether_a_passphrase_protects_them(ring):
    (bob,) = openpgp.read_keyring(ring["bob_secret"])
    (carol,) = [k for k in openpgp.read_keyring(ring["carol_secret"]) if not k.subkey]
    assert bob.secret and bob.protected is False
    assert carol.secret and carol.protected is True


def test_files_source_assets_and_findings(ring, tmp_path):
    (tmp_path / "keys.asc").write_bytes(ring["armored"])
    (tmp_path / "bob.asc").write_bytes(ring["bob_secret"])
    assets = build(source("f", "files", paths=[str(tmp_path)])).run().assets
    sub = next(a for a in assets if a.algorithm == "X25519")
    assert sub.name.startswith("OpenPGP subkey of Alice") and sub.purposes == ["encrypt"] and sub.expires
    bob = next(a for a in assets if a.key_type == "private-key")
    assert bob.extra["in_clear"] and bob.extra["passphrase_protected"] is False
    assert len(bob.extra["pgp_fingerprint"]) == 40
    found = {f.rule_id for f in evaluate([bob], Policy.default())}
    assert "quantum-vulnerable" in found  # the file checks depend on the folders above it, tested elsewhere


def test_not_keys():
    assert keyfiles.parse(b"-----BEGIN PGP MESSAGE-----\nhQEMA\n-----END PGP MESSAGE-----\n", "note.asc") == []
    assert not openpgp.looks_like_keyring(b"\x85\x01\x0c" + bytes(40))  # an encrypted message (PKESK, tag 1)
