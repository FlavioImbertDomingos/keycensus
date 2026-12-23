"""The merge-request gate: --fail-on-new-rule, --fail-on-quantum-increase and review.md, on real scans of a repo."""

from __future__ import annotations

import json

from click.testing import CliRunner

from keycensus.cli import main

BASE = """from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib

def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)

def digest(b):
    return hashlib.sha256(b).hexdigest()
"""


def _scan(cfg, out, *extra):
    return CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(out), "-f", "json", *map(str, extra)])


def _setup(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "keys.py").write_text(BASE)
    cfg = tmp_path / "c.yml"
    cfg.write_text(f"sources:\n  - name: app\n    type: code\n    paths: ['{repo}']\n")
    r = _scan(cfg, tmp_path / "main")
    assert r.exit_code == 0, r.output
    return repo, cfg, tmp_path / "main" / "inventory.json"


def test_one_more_rsa_call_passes_the_rule_gate_and_fails_the_quantum_gate(tmp_path):
    repo, cfg, base = _setup(tmp_path)
    (repo / "signer.py").write_text(BASE.replace("make_key", "make_signing_key"))
    r = _scan(cfg, tmp_path / "mr", "--baseline", base, "--fail-on-new-rule", "quantum-vulnerable")
    assert r.exit_code == 0, r.output  # RSA was already there: no new finding
    r = _scan(cfg, tmp_path / "mr2", "--baseline", base, "--fail-on-quantum-increase")
    assert r.exit_code == 3 and "1 more quantum-vulnerable crypto call(s)" in r.output
    md = (tmp_path / "mr2" / "review.md").read_text()
    assert "**Failing:** this change adds 1 quantum-vulnerable crypto call(s) in code." in md
    assert "| added | RSA-3072 (quantum-vulnerable) | `signer.py:5` | `cryptography rsa` | 1 |" in md
    assert "Quantum-vulnerable crypto calls in code: 1 before, 2 after (+1)." in md


def test_a_new_quantum_vulnerable_algorithm_fails_the_rule_gate(tmp_path):
    repo, cfg, base = _setup(tmp_path)
    (repo / "ec.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\n"
                                "k = ec.generate_private_key(ec.SECP256R1())\n")  # fmt: skip
    r = _scan(cfg, tmp_path / "mr", "--baseline", base, "--fail-on-new-rule", "quantum-*")
    assert r.exit_code == 3 and "new finding(s) of quantum-vulnerable" in r.output
    md = (tmp_path / "mr" / "review.md").read_text()
    assert "**Failing:** this change adds 1 finding(s) of `quantum-*`." in md
    assert "`quantum-vulnerable` (gate)" in md


def test_moving_a_call_and_removing_one_passes(tmp_path):
    repo, cfg, base = _setup(tmp_path)
    (repo / "keys.py").write_text("import hashlib\n\ndef digest(b):\n    return hashlib.sha256(b).hexdigest()\n")
    (repo / "moved.py").write_text(BASE)
    r = _scan(cfg, tmp_path / "mr", "--baseline", base, "--fail-on-quantum-increase",
              "--fail-on-new-rule", "quantum-vulnerable")  # fmt: skip
    assert r.exit_code == 0, r.output
    (repo / "moved.py").unlink()
    r = _scan(cfg, tmp_path / "mr2", "--baseline", base, "--fail-on-quantum-increase")
    assert r.exit_code == 0
    md = (tmp_path / "mr2" / "review.md").read_text()
    assert "(-1)" in md and "| removed | RSA-3072" in md and "Passing: no more quantum-vulnerable" in md


def test_tests_do_not_count(tmp_path):
    repo, cfg, base = _setup(tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_keys.py").write_text(BASE)
    r = _scan(cfg, tmp_path / "mr", "--baseline", base, "--fail-on-quantum-increase")
    assert r.exit_code == 0, r.output


def test_diff_review_format_and_a_typo_is_refused(tmp_path):
    repo, cfg, base = _setup(tmp_path)
    (repo / "signer.py").write_text(BASE)
    assert _scan(cfg, tmp_path / "mr").exit_code == 0
    after = tmp_path / "mr" / "inventory.json"
    r = CliRunner().invoke(main, ["diff", str(base), str(after), "-f", "review", "--fail-on-quantum-increase"])
    assert r.exit_code == 3 and r.output.startswith("## KeyCensus")
    r = CliRunner().invoke(main, ["diff", str(base), str(after), "--fail-on-new-rule", "quantum-vulnerabel"])
    assert r.exit_code != 0 and "no rule matches quantum-vulnerabel" in r.output
    r = _scan(cfg, tmp_path / "x", "--fail-on-new-rule", "quantum-vulnerable")
    assert r.exit_code != 0 and "need --baseline" in r.output
    assert json.loads(after.read_text())["tool"] == "keycensus"
