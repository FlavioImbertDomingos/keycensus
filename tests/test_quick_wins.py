"""Ignored lines with reasons, and TLS versions the scanning host cannot offer."""

from __future__ import annotations

import ssl

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, tls_endpoint
from keycensus.collectors.code import ignore_marker, scan_api
from keycensus.config import load
from keycensus.exporters import html_report
from keycensus.model import KIND_ALGORITHM, KIND_KEY, KIND_PROTOCOL, Inventory, SourceResult, utcnow
from keycensus.scanner import scan

from .conftest import FIXTURES, source
from .test_collectors import tls_server  # noqa: F401  (fixture)


def test_the_reason_is_the_text_after_the_marker():
    cases = {
        "x = md5(k)  # keycensus:ignore cache key, not security": "cache key, not security",
        "x = md5(k)  # keycensus:ignore  (not security-relevant)": "not security-relevant",
        "x = md5(k)  /* keycensus:ignore: legacy checksum */": "legacy checksum",
        "x = md5(k)  // keycensus:ignore": None,
        "x = md5(k)  <!-- keycensus:ignore -->": None,
    }
    for line, reason in cases.items():
        assert ignore_marker([line], 0) == (True, reason), line
    assert ignore_marker(["# keycensus:ignore etag only", "h = md5(b)"], 1) == (True, "etag only")
    assert ignore_marker(["h = md5(b)"], 0) == (False, None)


def test_ignored_lines_are_listed_with_their_reason():
    r = build(source("repo", "code", paths=[str(FIXTURES / "code-sample")])).run()
    rows = [x for x in r.coverage.ignored if x["file"] == "app.py"]
    assert rows == [{"file": "app.py", "line": 16, "reason": "not security-relevant", "what": "SHA-1",
                     "repository": str((FIXTURES / "code-sample").resolve())}]  # fmt: skip
    assert r.coverage.to_dict()["ignored"] == r.coverage.ignored
    inv = Inventory(generated_at=utcnow(), sources=[r], policy_name="default")
    html = html_report.render(inv)
    assert "Ignored lines (" in html and "not security-relevant" in html


def test_a_marker_without_a_reason_skips_the_line_unless_the_policy_wants_one():
    text = (
        "import hashlib\n"
        "h = hashlib.md5(b).hexdigest()  # keycensus:ignore\n"
        "k = hashlib.sha1(b)  # keycensus:ignore etag\n"
    )
    ignored: list[dict] = []
    assert scan_api(text, "python", "a.py", False, ignored) == []
    assert [(x["line"], x["reason"], x["what"]) for x in ignored] == [(2, None, "MD5"), (3, "etag", "SHA-1")]

    ignored = []
    hits = scan_api(text, "python", "a.py", False, ignored, require_reason=True)
    assert [(h.algorithm, h.line, h.unreasoned_ignore) for h in hits] == [("MD5", 2, True)]
    assert [x["line"] for x in ignored] == [3]


def test_ignore_without_reason_is_a_finding_when_enabled(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import hashlib\nh = hashlib.md5(b).hexdigest()  # keycensus:ignore\n")
    pack = tmp_path / "strict.yml"
    pack.write_text("name: strict\nversion: '1'\nrules:\n  ignore-without-reason: {enabled: true}\n")
    cfg = tmp_path / "keycensus.yml"
    cfg.write_text(f"policy: {pack}\nsources:\n  - name: repo\n    type: code\n    paths: [{repo}]\n")

    inv = scan(load(cfg))
    md5 = next(a for a in inv.assets if a.kind == KIND_ALGORITHM and a.algorithm == "MD5")
    assert md5.extra["ignore_without_reason"] == [{"file": "a.py", "line": 2}]
    f = [f for f in inv.findings if f.rule_id == "ignore-without-reason"]
    assert len(f) == 1 and "a.py:2" in f[0].detail and f[0].severity == "low"

    default = scan(load(cfg), policy=Policy.default())  # off by default: the line is skipped as before
    assert not [a for a in default.assets if a.algorithm == "MD5"]
    assert default.sources[0].coverage.ignored[0]["reason"] is None


def test_hardcoded_key_marker_without_reason(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = (
        ec.generate_private_key(ec.SECP256R1())
        .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        .decode()
    )
    (tmp_path / "a.py").write_text(f'# keycensus:ignore\nK = """{key}"""\n')
    (tmp_path / "b.py").write_text(f'# keycensus:ignore sample key for the docs\nK = """{key}"""\n')
    r = build(source("repo", "code", paths=[str(tmp_path)], require_ignore_reason=True)).run()
    keys = [a for a in r.assets if a.kind == KIND_KEY]
    assert [a.extra["file"] for a in keys] == ["a.py"]
    assert keys[0].extra["ignore_without_reason"] == [{"file": "a.py", "line": 2}]
    assert [(x["file"], x["reason"], x["what"]) for x in r.coverage.ignored] == [
        ("b.py", "sample key for the docs", "private key")]  # fmt: skip
    p = Policy.default()
    p.rules["ignore-without-reason"] = {"enabled": True, "severity": "low"}
    assert any(f.rule_id == "ignore-without-reason" for f in evaluate(keys, p))


def test_tls_versions_the_host_cannot_offer_are_not_tested(tls_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(
        tls_endpoint, "local_can_offer", lambda v: v not in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)
    )
    res = build(source("edge", "tls", endpoints=[f"127.0.0.1:{tls_server}"], timeout=3)).run()
    proto = next(a for a in res.assets if a.kind == KIND_PROTOCOL)
    assert proto.weak_versions_accepted == [] and proto.extra["versions_not_tested"] == ["TLSv1", "TLSv1.1"]
    f = [f for f in evaluate([proto], Policy.default()) if f.rule_id.startswith("tls-")]
    assert [(x.rule_id, x.severity) for x in f] == [("tls-versions-not-tested", "info")]
    assert "not evidence that it refuses" in f[0].detail


def test_local_can_offer_tls12():
    assert tls_endpoint.local_can_offer(ssl.TLSVersion.TLSv1_2) is True


def test_source_result_round_trips_ignored_lines():
    r = SourceResult(name="repo", type="code")
    r.coverage.ignored = [{"file": "a.py", "line": 2, "reason": None, "what": "MD5"}]
    inv = Inventory(generated_at=utcnow(), sources=[r], policy_name="default")
    back = Inventory.from_dict(inv.to_dict())
    assert back.sources[0].coverage.ignored == r.coverage.ignored
