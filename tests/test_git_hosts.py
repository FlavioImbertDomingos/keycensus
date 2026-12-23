"""GitHub and GitLab keys: members' SSH, signing and GPG keys, deploy keys, GitLab's SSH key restrictions, and the
findings they get. The APIs are mocked with `responses`; the keys are real ones generated here or in fixtures."""

from __future__ import annotations

import base64
import struct
import time

import responses
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, openpgp

from .conftest import FIXTURES, source

GH = "https://api.github.com"
GL = "https://gitlab.example.com/api/v4"


def _ssh(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


RSA2048 = _ssh(rsa.generate_private_key(65537, 2048))
RSA1024 = _ssh(rsa.generate_private_key(65537, 1024))
ED = _ssh(ed25519.Ed25519PrivateKey.generate())
P256 = _ssh(ec.generate_private_key(ec.SECP256R1()))
DSA = _ssh(dsa.generate_private_key(1024))
HYBRID = (FIXTURES / "ssh-pq" / "id_mldsa44_ed25519.pub").read_text().split()[:2]
EXPERIMENTAL = (FIXTURES / "ssh-pq" / "id_experimental.pub").read_text().split()[:2]


def _packet(body: bytes, tag: int = 6) -> bytes:
    n = len(body)
    head = bytes([0xC0 | tag]) + (bytes([n]) if n < 192 else bytes([255]) + struct.pack(">I", n))
    return head + body


def _mpi(n: int) -> bytes:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return struct.pack(">H", n.bit_length()) + b


def _armor(data: bytes) -> str:
    return ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n" + base64.b64encode(data).decode()
            + "\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n")  # fmt: skip


T = struct.pack(">I", int(time.time()) - 86400)
PGP_RSA3072 = _armor(_packet(b"\x04" + T + b"\x01" + _mpi((1 << 3071) | 1) + _mpi(65537)))
PGP_ED25519 = _armor(_packet(b"\x04" + T + bytes([22, 9]) + bytes.fromhex("2b06010401da470f01") + _mpi(1 << 262)))
PGP_MLDSA = _armor(_packet(b"\x06" + T + struct.pack(">I", 32 + 1952) + bytes([30]) + bytes(32 + 1952)))


def test_openpgp_reads_algorithm_size_and_curve():
    r = openpgp.parse(PGP_RSA3072)
    assert (r.algorithm, r.key_size, r.version) == ("RSA", 3072, 4) and len(r.fingerprint) == 40
    e = openpgp.parse(PGP_ED25519)
    assert (e.algorithm, e.curve) == ("Ed25519", "Ed25519")
    m = openpgp.parse(PGP_MLDSA)
    assert (m.algorithm, m.key_size, m.extra["composite"], m.version) == ("ML-DSA", 65, "Ed25519", 6)


def _gh_pages():
    responses.get(f"{GH}/orgs/acme/members", json=[{"login": "alice"}, {"login": "bob"}])
    responses.get(f"{GH}/users/alice/keys", json=[{"id": 1, "key": RSA1024}, {"id": 2, "key": " ".join(HYBRID)}])
    responses.get(f"{GH}/users/alice/ssh_signing_keys",
                  json=[{"id": 3, "key": ED, "title": "laptop", "created_at": "2026-01-02T03:04:05Z"}])  # fmt: skip
    responses.get(f"{GH}/users/alice/gpg_keys", json=[{"id": 4, "raw_key": PGP_RSA3072, "can_sign": True}])
    responses.get(f"{GH}/users/bob/keys", json=[{"id": 5, "key": " ".join(EXPERIMENTAL)}])
    responses.get(f"{GH}/users/bob/ssh_signing_keys", json=[])
    responses.get(f"{GH}/users/bob/gpg_keys", json=[])
    responses.get(f"{GH}/orgs/acme/repos", json=[{"full_name": "acme/api"}, {"full_name": "acme/old", "archived": True},
                                                {"full_name": "acme/web"}])  # fmt: skip
    responses.get(f"{GH}/repos/acme/api/keys", json=[{"id": 6, "key": RSA2048, "title": "ci", "read_only": False,
                                                      "created_at": "2025-05-05T00:00:00Z"}])  # fmt: skip
    responses.get(f"{GH}/repos/acme/web/keys", status=404, json={"message": "Not Found"})


@responses.activate
def test_github_organization(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ghp_test")
    _gh_pages()
    r = build(source("gh", "github", organization="acme", token_env="GH_TOKEN")).run()
    assert r.error is None
    by = {a.native_id: a for a in r.assets}
    assert set(by) == {"ssh:alice:1", "ssh:alice:2", "sshsign:alice:3", "gpg:alice:4", "ssh:bob:5", "deploy:acme/api:6"}
    assert (by["ssh:alice:1"].algorithm, by["ssh:alice:1"].key_size) == ("RSA", 1024)
    assert by["ssh:alice:2"].algorithm == "ML-DSA" and by["ssh:alice:2"].extra["composite"] == "Ed25519"
    assert by["sshsign:alice:3"].extra["usage"] == "signing" and by["sshsign:alice:3"].name == "alice: laptop"
    assert by["gpg:alice:4"].key_size == 3072 and by["gpg:alice:4"].extra["can_sign"] is True
    deploy = by["deploy:acme/api:6"]
    assert (
        deploy.extra["usage"] == "deploy"
        and deploy.extra["read_only"] is False
        and deploy.location == "api.github.com/acme/api"
    )
    assert responses.calls[0].request.headers["Authorization"] == "Bearer ghp_test"
    assert r.status == "partial" and any("acme/web" in g for g in r.coverage.gap_ids)
    found = {(f.asset_id, f.rule_id) for f in evaluate(r.assets, Policy.default())}
    ids = {a.native_id: a.id for a in r.assets}
    assert (ids["ssh:alice:1"], "weak-key-size") in found
    assert (ids["deploy:acme/api:6"], "quantum-vulnerable") in found
    assert not {rule for aid, rule in found if aid == ids["ssh:alice:2"]} & {"quantum-vulnerable", "weak-key-size"}
    assert any(aid == ids["ssh:bob:5"] for aid, _ in found)  # the experimental format is flagged


@responses.activate
def test_gitlab_instance_with_an_admin_token(monkeypatch):
    monkeypatch.setenv("GL_TOKEN", "glpat-test")
    responses.get(f"{GL}/version", json={"version": "18.6.1-ee"})
    responses.get(f"{GL}/users", json=[{"id": 7, "username": "carol"}, {"id": 8, "username": "ci-bot", "bot": True}])
    responses.get(f"{GL}/users/7/keys", json=[
        {"id": 11, "title": "old", "key": DSA, "usage_type": "auth", "created_at": "2019-01-01T00:00:00Z",
         "expires_at": "2020-01-01T00:00:00Z", "last_used_at": "2019-12-30T10:00:00Z"},
        {"id": 12, "title": "signing", "key": P256, "usage_type": "signing"}])  # fmt: skip
    responses.get(f"{GL}/users/7/gpg_keys", json=[{"id": 13, "key": PGP_ED25519}])
    writes = [{"path_with_namespace": "g/app"}]
    responses.get(f"{GL}/deploy_keys", json=[{"id": 14, "title": "deployer", "key": RSA2048,
                                              "projects_with_write_access": writes}])  # fmt: skip
    settings = {
        "rsa_key_restriction": 0,
        "dsa_key_restriction": 0,
        "ecdsa_key_restriction": 256,
        "ed25519_key_restriction": 0,
        "ecdsa_sk_key_restriction": -1,
        "ed25519_sk_key_restriction": 0,
    }
    responses.get(f"{GL}/application/settings", json=settings)
    r = build(source("gl", "gitlab", url="https://gitlab.example.com", token_env="GL_TOKEN")).run()
    assert r.error is None and r.status == "complete"
    by = {a.native_id: a for a in r.assets}
    assert set(by) == {"ssh:carol:11", "ssh:carol:12", "gpg:carol:13", "deploy:14", "gitlab.example.com:ssh-key-policy"}
    old = by["ssh:carol:11"]
    assert old.algorithm == "DSA" and old.state == "deactivated" and old.extra["last_used"].startswith("2019")
    assert by["deploy:14"].extra["write_access"] == ["g/app"] and by["deploy:14"].extra["read_only"] is False
    pol = by["gitlab.example.com:ssh-key-policy"]
    assert pol.extra["gitlab_version"] == "18.6.1-ee" and "ECDSA-SK" not in pol.cipher_suites
    assert responses.calls[0].request.headers["PRIVATE-TOKEN"] == "glpat-test"
    f = next(f for f in evaluate(r.assets, Policy.default()) if f.rule_id == "ssh-key-policy-weak")
    assert f.severity == "medium" and "DSA keys and RSA keys of any size" in f.title


@responses.activate
def test_gitlab_group_without_admin_rights(monkeypatch):
    monkeypatch.setenv("GL_TOKEN", "glpat-test")
    responses.get(f"{GL}/version", status=401, json={})
    responses.get(f"{GL}/groups/platform/members/all", json=[{"id": 9, "username": "dave"}])
    responses.get(f"{GL}/users/9/keys", json=[{"id": 21, "key": ED, "title": "work"}])
    responses.get(f"{GL}/users/9/gpg_keys", json=[])
    responses.get(f"{GL}/groups/platform/projects", json=[{"id": 31, "path_with_namespace": "platform/api"}])
    responses.get(f"{GL}/projects/31/deploy_keys", json=[{"id": 41, "key": RSA2048, "can_push": False}])
    r = build(source("gl", "gitlab", url="https://gitlab.example.com", group="platform", token_env="GL_TOKEN")).run()
    assert r.error is None
    by = {a.native_id: a for a in r.assets}
    assert set(by) == {"ssh:dave:21", "deploy:41"} and by["deploy:41"].extra["read_only"] is True
    assert by["ssh:dave:21"].extra["usage"] == "auth_and_signing"
    assert not any("/application/settings" in c.request.url for c in responses.calls)


@responses.activate
def test_a_safe_policy_and_errors(monkeypatch):
    responses.get(f"{GL}/version", json={"version": "18.6.1"})
    responses.get(f"{GL}/users", json=[])
    responses.get(f"{GL}/deploy_keys", status=403, json={"message": "403 Forbidden"})
    responses.get(f"{GL}/projects", json=[])
    responses.get(f"{GL}/application/settings", status=403, json={"message": "403 Forbidden"})
    r = build(source("gl", "gitlab", url="https://gitlab.example.com")).run()
    assert r.assets == [] and r.status == "partial"
    assert build(source("gh", "github")).run().error.endswith("needs 'organization', 'users' or 'repositories'")
