"""The git source: how commits and tags are signed, read from real repositories.

GnuPG signs where it is installed; SSH and X.509 signatures are built here in their exact wire formats
(SSHSIG, CMS SignedData) and written into commit objects with `git hash-object`, so the tests need no
ssh-keygen or gitsign."""

from __future__ import annotations

import base64
import datetime
import os
import shutil
import struct
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors import git_signatures as gs

from .conftest import source

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
HAS_GPG = shutil.which("gpg") is not None


@pytest.fixture
def env(tmp_path, monkeypatch):
    """An isolated git and GnuPG: no global or system config, a keyring of our own.

    The keyring lives under /tmp, not tmp_path: gpg-agent's socket goes in it, and a Unix socket path may be
    at most 104 bytes on macOS, which pytest's temporary folders there already exceed."""
    gnupg = Path(tempfile.mkdtemp(prefix="kc-gpg-", dir="/tmp" if os.path.isdir("/tmp") else None))
    gnupg.chmod(0o700)
    for k, v in {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GNUPGHOME": str(gnupg),
                 "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com", "GIT_COMMITTER_NAME": "Dev",
                 "GIT_COMMITTER_EMAIL": "dev@example.com"}.items():  # fmt: skip
        monkeypatch.setenv(k, v)
    yield tmp_path
    if HAS_GPG:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True, check=False)
    shutil.rmtree(gnupg, ignore_errors=True)


def git(repo, *args, stdin=None, **env):
    res = subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True, check=True,
                         env={**os.environ, **env})  # fmt: skip
    return res.stdout.decode().strip()


def new_repo(root, name="repo"):
    repo = root / name
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    return repo


def commit(repo, msg, *sign, **env):
    (repo / "f").write_text(msg)
    git(repo, "add", "f")
    git(repo, "commit", "-q", *sign, "-m", msg, **env)


def gpg_key(uid, algo):
    res = subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                          uid, algo, "sign", "never"], capture_output=True, check=False)  # fmt: skip
    if res.returncode != 0:
        pytest.skip(f"this GnuPG cannot make a test key: {res.stderr.decode(errors='replace').strip()[-300:]}")


def scan(root, **opt):
    r = build(source("repos", "git", paths=[str(root)], **opt)).run()
    return r, _group(r.assets)


def _group(assets):
    out: dict = {}
    for a in assets:
        out.setdefault(a.kind, []).append(a)
    return out


def rules(assets):
    return {f.rule_id for f in evaluate(assets, Policy.default())}


# ---------------------------------------------------------------- signatures built in their wire formats


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def sshsig(blob: bytes, hash_alg=b"sha512") -> str:
    raw = b"SSHSIG" + struct.pack(">I", 1) + _s(blob) + _s(b"git") + _s(b"") + _s(hash_alg) + _s(_s(b"x") + _s(b"y"))
    body = "\n".join(textwrap.wrap(base64.b64encode(raw).decode(), 70))
    return f"-----BEGIN SSH SIGNATURE-----\n{body}\n-----END SSH SIGNATURE-----"


def ed25519_blob() -> bytes:
    k = ed25519.Ed25519PrivateKey.generate().public_key()
    return base64.b64decode(
        k.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).split()[1]
    )


def mldsa_hybrid_blob() -> bytes:
    return _s(b"ssh-mldsa44-ed25519") + _s(os.urandom(1312 + 32))


def cms_signature() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.EMAIL_ADDRESS, "dev@example.com")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sigstore-intermediate")]))
            .public_key(key.public_key()).serial_number(1).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(minutes=10))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))  # fmt: skip
    der = (pkcs7.PKCS7SignatureBuilder().set_data(b"commit").add_signer(cert, key, hashes.SHA256())
           .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))  # fmt: skip
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    return f"-----BEGIN SIGNED MESSAGE-----\n{body}\n-----END SIGNED MESSAGE-----"


def signed_commit(repo, block: str, msg: str) -> None:
    """A commit object carrying `block` as its gpgsig header, put on HEAD."""
    tree = git(repo, "write-tree")
    parent = git(repo, "rev-parse", "HEAD")
    when = f"{int(datetime.datetime.now(datetime.UTC).timestamp())} +0000"
    sig = "\n ".join(block.splitlines())
    obj = (f"tree {tree}\nparent {parent}\nauthor Dev <dev@example.com> {when}\n"
           f"committer Dev <dev@example.com> {when}\ngpgsig {sig}\n\n{msg}\n")  # fmt: skip
    sha = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", stdin=obj.encode())
    git(repo, "update-ref", "HEAD", sha)


# ---------------------------------------------------------------- tests


@pytest.mark.skipif(not HAS_GPG, reason="GnuPG is not installed")
def test_gpg_signed_history_tags_and_keys(env):
    gpg_key("Dev One <dev1@example.com>", "rsa3072")
    gpg_key("Dev Two <dev2@example.com>", "ed25519")
    repo = new_repo(env)
    commit(repo, "one", "-S", "--gpg-sign=dev1@example.com")
    commit(repo, "two", "-S", "--gpg-sign=dev1@example.com")
    commit(repo, "three")
    commit(repo, "four", "-S", "--gpg-sign=dev2@example.com", GIT_COMMITTER_EMAIL="dev2@example.com")
    git(repo, "tag", "-s", "v1", "-m", "v1", "-u", "dev1@example.com")
    git(repo, "tag", "v0")
    r, by = scan(env)
    (summary,) = by["protocol"]
    info = summary.extra["git_signing"]
    assert summary.protocol == "git signing" and info["commits"] == 4
    assert (info["signed"], info["unsigned"]) == (3, 1)
    assert info["by_algorithm"] == {"RSA-3072": 2, "Ed25519": 1}
    assert info["tags"] == {"annotated": 1, "lightweight": 1, "by_algorithm": {"RSA-3072": 1}}
    keys = {k.algorithm: k for k in by["key"]}
    rsa = keys["RSA"]
    assert rsa.key_size == 3072 and rsa.extra["commits_signed"] == 2 and rsa.extra["tags_signed"] == 1
    assert rsa.extra["signers"] == ["dev@example.com"] and len(rsa.extra["pgp_fingerprint"]) == 40
    assert keys["Ed25519"].extra["signers"] == ["dev2@example.com"]
    found = rules(r.assets)
    assert "git-commits-unsigned" in found and "quantum-vulnerable" in found
    assert "no-creation-date" not in found and "git-signature-weak-hash" not in found
    assert r.status == "complete"


@pytest.mark.skipif(not HAS_GPG, reason="GnuPG is not installed")
def test_sha1_signatures_are_a_finding(env):
    gpg_key("Old <old@example.com>", "rsa2048")
    (Path(os.environ["GNUPGHOME"]) / "gpg.conf").write_text("digest-algo SHA1\n")
    repo = new_repo(env)
    commit(repo, "old", "-S", "--gpg-sign=old@example.com")
    r, by = scan(env)
    assert by["key"][0].extra["signature_hashes"] == ["SHA-1"]
    assert "git-signature-weak-hash" in rules(r.assets)


def test_ssh_hybrid_and_x509_signatures(env):
    repo = new_repo(env)
    commit(repo, "base")
    signed_commit(repo, sshsig(ed25519_blob()), "ssh ed25519")
    signed_commit(repo, sshsig(mldsa_hybrid_blob()), "ssh ml-dsa")
    signed_commit(repo, cms_signature(), "gitsign")
    r, by = scan(env)
    info = by["protocol"][0].extra["git_signing"]
    assert info["by_format"] == {"ssh": 2, "x509": 1}
    assert info["by_algorithm"] == {"Ed25519": 1, "ML-DSA-44": 1, "ECDSA P-256": 1}
    keys = {k.algorithm: k for k in by["key"]}
    assert keys["ML-DSA"].extra["composite"] == "Ed25519" and keys["ML-DSA"].extra["ssh_fingerprint"]
    assert keys["EC"].extra["sigstore"] is True and "dev@example.com" in keys["EC"].extra["subject"]
    assert keys["Ed25519"].extra["signature_hashes"] == ["SHA-512"]


def test_monthly_counts_and_the_window(env):
    repo = new_repo(env)
    commit(repo, "ancient", GIT_COMMITTER_DATE="2019-05-01T12:00:00Z")
    commit(repo, "recent")
    r, by = scan(env, since="30d")
    info = by["protocol"][0].extra["git_signing"]
    assert info["commits"] == 1 and list(info["monthly"]) == [datetime.datetime.now(datetime.UTC).strftime("%Y-%m")]
    r, by = scan(env, since="2019-01-01")
    assert by["protocol"][0].extra["git_signing"]["commits"] == 2


def test_allowed_signers_lists_unused_keys(env):
    repo = new_repo(env)
    commit(repo, "base")
    blob = ed25519_blob()
    line = f"alice@example.com ssh-ed25519 {base64.b64encode(blob).decode()} laptop\n"
    (repo / ".allowed_signers").write_text(line)
    r, by = scan(env)
    (key,) = by["key"]
    assert key.extra["allowed_signers"] == ["alice@example.com"] and key.extra["commits_signed"] == 0
    assert by["protocol"][0].extra["git_signing"]["allowed_signers_file"].endswith(".allowed_signers")


def test_folders_of_repositories_and_gaps(env, monkeypatch):
    for n in ("a", "b"):
        commit(new_repo(env / "srv", n), "x")
    (env / "srv" / "notes").mkdir()
    r, by = scan(env / "srv")
    assert len(by["protocol"]) == 2 and r.status == "complete"
    r = build(source("repos", "git", paths=[str(env / "srv" / "notes")])).run()
    assert r.status != "complete"
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    r = build(source("repos", "git", paths=[str(env / "srv")])).run()
    assert r.status != "complete" and r.assets == []


def test_parse_rejects_what_git_does_not_write():
    with pytest.raises(gs.SignatureError):
        gs.parse("-----BEGIN PGP MESSAGE-----\nAAAA\n-----END PGP MESSAGE-----")
    assert gs.find_block("release 1.0\n") is None
