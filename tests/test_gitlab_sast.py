"""GitLab SAST report: valid against GitLab's security report schema 15.0.7, one vulnerability per call site in
the repository, stable ids, nothing from key stores, and written by `-f gitlab-sast`."""

from __future__ import annotations

import json
import shutil

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jsonschema import Draft7Validator

from keycensus.analysis.policy import Policy, evaluate
from keycensus.cli import main
from keycensus.collectors import build
from keycensus.exporters import FORMATS, gitlab_sast
from keycensus.model import Inventory, SourceResult, utcnow

from .conftest import FIXTURES, source


@pytest.fixture(scope="module")
def validator():
    return Draft7Validator(json.loads((FIXTURES / "gitlab" / "sast-report-format-15.0.7.json").read_text()))


@pytest.fixture
def repo_inv(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "code-sample", repo)
    (repo / "config").mkdir()
    key = rsa.generate_private_key(65537, 2048)
    (repo / "config" / "signing.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))  # fmt: skip
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_hash.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    inv = Inventory(generated_at=utcnow(), sources=[build(source("repo", "code", paths=[str(repo)])).run()])
    inv.findings = evaluate(inv.assets, Policy.default())
    return inv, repo


def test_valid_and_one_vulnerability_per_call_site(repo_inv, validator):
    inv, repo = repo_inv
    report = json.loads(gitlab_sast.render(inv, cwd=repo))
    assert not [e.message for e in validator.iter_errors(report)]
    assert report["version"] == "15.0.7" and report["scan"]["type"] == "sast"
    assert report["scan"]["analyzer"]["id"] == "keycensus" and report["scan"]["status"] == "success"
    vulns = report["vulnerabilities"]
    files = {v["location"]["file"] for v in vulns}
    assert files and not any(f.startswith(("/", "file:")) for f in files)
    assert not any(f.startswith("tests/") for f in files)  # calls in tests are left out
    md5 = [v for v in vulns if v["identifiers"][0]["value"] == "weak-hash"]
    assert md5 and all(v["location"]["start_line"] >= 1 for v in md5)
    assert (md5[0]["identifiers"][1]["type"], md5[0]["identifiers"][1]["value"]) == ("cwe", "328")
    hard = next(v for v in vulns if v["location"]["file"] == "config/signing.pem")
    assert hard["identifiers"][0]["value"] == "hardcoded-private-key" and hard["severity"] in ("Critical", "High")
    rules = {i["value"] for i in report["scan"]["primary_identifiers"]}
    assert rules == {v["identifiers"][0]["value"] for v in vulns}


def test_ids_are_stable_and_unique(repo_inv):
    inv, repo = repo_inv
    a = [v["id"] for v in json.loads(gitlab_sast.render(inv, cwd=repo))["vulnerabilities"]]
    b = [v["id"] for v in json.loads(gitlab_sast.render(inv, cwd=repo))["vulnerabilities"]]
    assert a == b and len(set(a)) == len(a)


def test_key_stores_and_paths_outside_the_repository_are_left_out(repo_inv, sample_inventory, tmp_path, validator):
    inv, _ = repo_inv
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert json.loads(gitlab_sast.render(inv, cwd=elsewhere))["vulnerabilities"] == []
    report = json.loads(gitlab_sast.render(sample_inventory, cwd=tmp_path))
    assert report["vulnerabilities"] == [] and not list(validator.iter_errors(report))


def test_a_failed_scan_says_so(validator):
    inv = Inventory(generated_at=utcnow(), sources=[SourceResult(name="x", type="code", error="boom")])
    report = json.loads(gitlab_sast.render(inv))
    assert report["scan"]["status"] == "failure" and not list(validator.iter_errors(report))


def test_cli_writes_gl_sast_report(tmp_path):
    assert FORMATS["gitlab-sast"][1] == "gl-sast-report.json"
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "code-sample", repo)
    cfg = repo / ".keycensus.yml"
    cfg.write_text("sources:\n  - {name: repo, type: code, paths: ['.']}\n")
    res = CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(tmp_path / "out"), "-f", "gitlab-sast"])
    assert res.exit_code == 0, res.output
    report = json.loads((tmp_path / "out" / "gl-sast-report.json").read_text())
    assert report["vulnerabilities"]
