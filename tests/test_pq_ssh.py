"""Hybrid post-quantum SSH keys (ssh-mldsa44-ed25519): key files, certificates, known_hosts, authorized_keys,
the SSH probe, and the experimental format of OpenSSH 10.4 and 10.5."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import time
from datetime import date
from pathlib import Path

import pytest

from keycensus.analysis import strength
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, ssh_probe
from keycensus.collectors.keyfiles import parse
from keycensus.exporters import cbom
from keycensus.model import KIND_CERTIFICATE, KIND_KEY, CryptoAsset

from .conftest import source
from .test_discovery import FakeSsh, _closed_port

FIX = Path(__file__).parent / "fixtures" / "ssh-pq"


def _assets(tmp_path, *names) -> list[CryptoAsset]:
    for n in names:
        shutil.copy(FIX / n, tmp_path / n)
    res = build(source("pq", "files", paths=[str(tmp_path)])).run()
    assert res.error is None
    return res.assets


def _rules(assets) -> set[tuple[str, str]]:
    return {(f.rule_id, f.asset_name) for f in evaluate(assets, Policy.default())}


def test_public_key_is_a_hybrid_ml_dsa_key(tmp_path):
    (a,) = _assets(tmp_path, "id_mldsa44_ed25519.pub")
    assert (a.kind, a.algorithm, a.key_size) == (KIND_KEY, "ML-DSA", 44)
    assert a.extra["composite"] == "Ed25519" and a.extra["ssh_key_type"] == "ssh-mldsa44-ed25519"
    assert a.display_algorithm == "ML-DSA-44+Ed25519"
    s = strength.assess(a)
    assert s.quantum_class == strength.QUANTUM_HYBRID and s.nist_quantum_level == 2
    rules = {r for r, _ in _rules([a])}
    assert not rules & {"quantum-vulnerable", "unknown-algorithm", "ssh-experimental-pq-key"}


def test_certificate_known_hosts_and_authorized_keys(tmp_path):
    assets = _assets(
        tmp_path, "id_mldsa44_ed25519.pub", "id_mldsa44_ed25519-cert.pub", "known_hosts", "authorized_keys"
    )
    cert = next(a for a in assets if a.kind == KIND_CERTIFICATE and a.name == "deploy-cert")
    assert (cert.algorithm, cert.key_size, cert.extra["composite"]) == ("ML-DSA", 44, "Ed25519")
    assert cert.extra["principals"] == ["deploy", "git"] and cert.extra["ssh_certificate"] == "user"
    assert cert.extra["ssh_ca_key_type"] == "ssh-mldsa44-ed25519" and cert.issuer.startswith("ssh-ca SHA256:")
    assert cert.expires is not None
    key = next(a for a in assets if a.kind == KIND_KEY and a.location.endswith("id_mldsa44_ed25519.pub"))
    assert cert.public_key_sha256 == key.public_key_sha256  # the certificate certifies that key

    hosts = {a.extra.get("hosts"): a for a in assets if a.extra.get("ssh_role") == "known-host"}
    assert set(hosts) == {"git.example.com,203.0.113.7", "old.example.com", "ed.example.com"}
    assert strength.assess(hosts["git.example.com,203.0.113.7"]).quantum_class == strength.QUANTUM_HYBRID
    assert hosts["old.example.com"].extra["ssh_experimental_format"] is True
    assert strength.assess(hosts["ed.example.com"]).quantum_class == strength.QUANTUM_VULNERABLE

    auth = [a for a in assets if a.extra.get("ssh_role") == "authorized-key"]
    assert len(auth) == 2 and auth[0].extra["options"] == 'from="10.0.0.0/8",no-pty'


def test_experimental_format_gets_its_own_finding(tmp_path):
    assets = _assets(tmp_path, "id_experimental.pub", "id_experimental-cert.pub")
    assert all(a.extra["ssh_experimental_format"] for a in assets)
    assert all(strength.assess(a).quantum_class == strength.QUANTUM_HYBRID for a in assets)
    found = [f for f in evaluate(assets, Policy.default()) if f.rule_id == "ssh-experimental-pq-key"]
    assert len(found) == 2 and {f.severity for f in found} == {"medium"}
    assert "ssh-keygen -t mldsa44-ed25519" in found[0].remediation


def test_wrong_length_is_not_a_key():
    line = (FIX / "id_mldsa44_ed25519.pub").read_text().split()
    blob = base64.b64decode(line[1])[:-1]
    bad = f"{line[0]} {base64.b64encode(blob).decode()} truncated\n"
    assert parse(bad.encode(), "x.pub") == []


def test_cbom_keeps_hybrid_apart_from_pure_ml_dsa(tmp_path):
    (a,) = _assets(tmp_path, "id_mldsa44_ed25519.pub")
    pure = CryptoAsset(source="v", source_type="vault", kind=KIND_KEY, name="k", native_id="k", algorithm="ML-DSA",
                       key_size=44)  # fmt: skip
    assert cbom._alg_ref(a, True) == "alg:ML-DSA-44+Ed25519" and cbom._alg_ref(pure, True) == "alg:ML-DSA-44"
    assert {"name": "keycensus:composite", "value": "Ed25519"} in cbom._props(a)


# --------------------------------------------------------------------- SSH servers
def _probe(**kw):
    srv = FakeSsh(["mlkem768x25519-sha256"], **kw)
    try:
        col = build(source("ssh", "ssh", endpoints=[f"127.0.0.1:{srv.port}"], timeout=1))
        (a,) = col.collect()
    finally:
        srv.close()
    return a, {r for r, _ in _rules([a])}


def test_server_with_a_hybrid_host_key():
    a, rules = _probe(hostkey=("ssh-mldsa44-ed25519", "ssh-ed25519"))
    assert a.extra["host_key"] == {"pq_offered": ["ssh-mldsa44-ed25519"], "experimental": []}
    assert not rules & {"quantum-vulnerable-host-key", "ssh-experimental-pq-key"}


def test_server_with_classical_host_keys_only():
    a, rules = _probe(hostkey=("ssh-ed25519", "rsa-sha2-512"))
    assert a.extra["host_key"]["pq_offered"] == []
    assert "quantum-vulnerable-host-key" in rules and "ssh-experimental-pq-key" not in rules


def test_server_with_only_the_experimental_host_key():
    a, rules = _probe(hostkey=("ssh-mldsa44-ed25519@openssh.com", "ssh-ed25519"))
    assert a.extra["host_key"]["experimental"] == ["ssh-mldsa44-ed25519@openssh.com"]
    assert {"quantum-vulnerable-host-key", "ssh-experimental-pq-key"} <= rules


def test_nist_pqc_pack_grades_the_host_key_up():
    p = Policy.load("nist-pqc")
    p.as_of = date(2031, 6, 1)
    assert p.severity("quantum-vulnerable-host-key") == "medium"


# --------------------------------------------------------------------- real OpenSSH 10.6 or later
def _openssh_with_mldsa() -> tuple[str, str] | None:
    """ssh-keygen and sshd that make ssh-mldsa44-ed25519 keys: from $KEYCENSUS_OPENSSH_BIN, else PATH."""
    where = os.environ.get("KEYCENSUS_OPENSSH_BIN")
    keygen = shutil.which("ssh-keygen", path=where) if where else shutil.which("ssh-keygen")
    sshd = shutil.which("sshd", path=where) if where else (shutil.which("sshd") or "/usr/sbin/sshd")
    if not keygen or not sshd or not os.path.exists(sshd):
        return None
    with tempfile.TemporaryDirectory() as d:
        made = subprocess.run([keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", os.path.join(d, "k")],
                              capture_output=True)  # fmt: skip
    return (keygen, sshd) if made.returncode == 0 else None


OPENSSH = None if os.name == "nt" else _openssh_with_mldsa()


@pytest.mark.skipif(OPENSSH is None, reason="needs ssh-keygen from OpenSSH 10.6 or later")
def test_keys_made_by_ssh_keygen(tmp_path):
    keygen, _ = OPENSSH
    subprocess.run([keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "t@example", "-f",
                    str(tmp_path / "id_mldsa44_ed25519")], check=True)  # fmt: skip
    assets = build(source("pq", "files", paths=[str(tmp_path)])).run().assets
    priv = next(a for a in assets if a.key_type == "private-key")
    pub = next(a for a in assets if a.key_type == "public-key")
    assert (priv.algorithm, priv.key_size, priv.extra["composite"]) == ("ML-DSA", 44, "Ed25519")
    assert priv.public_key_sha256 == pub.public_key_sha256 and priv.extra["in_clear"] is True
    assert "quantum-vulnerable" not in {r for r, _ in _rules(assets)}


@pytest.mark.skipif(OPENSSH is None or os.geteuid() != 0, reason="needs sshd from OpenSSH 10.6 or later, and root")
def test_against_real_sshd_with_a_hybrid_host_key(tmp_path):
    keygen, sshd = OPENSSH
    hk = tmp_path / "ssh_host_mldsa44_ed25519_key"
    subprocess.run([keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", str(hk)], check=True)
    port = _closed_port()
    cfg = f"Port {port}\nListenAddress 127.0.0.1\nHostKey {hk}\nPidFile {tmp_path}/pid\n"
    for option, helper in (("SshdSessionPath", "sshd-session"), ("SshdAuthPath", "sshd-auth")):
        beside = Path(sshd).parent / helper  # a build that is not installed keeps its helpers next to sshd
        if beside.exists():
            cfg += f"{option} {beside}\n"
    (tmp_path / "cfg").write_text(cfg)
    os.makedirs("/run/sshd", exist_ok=True)
    proc = subprocess.Popen([sshd, "-D", "-f", str(tmp_path / "cfg")])
    try:
        info = None
        for _ in range(50):
            try:
                info = ssh_probe.probe("127.0.0.1", port, 2)
                break
            except OSError:
                time.sleep(0.1)
        assert info is not None and info.pq_host_keys == ["ssh-mldsa44-ed25519"]
    finally:
        proc.terminate()
