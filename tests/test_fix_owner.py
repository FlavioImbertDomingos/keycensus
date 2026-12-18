"""Who can fix it: yours, a public CA's, the OS vendor's or a product vendor's."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

from keycensus.analysis.brief import _now
from keycensus.analysis.fix_owner import classify, counts
from keycensus.analysis.policy import Policy, evaluate
from keycensus.exporters import html_report
from keycensus.mcp_server import InventoryStore, Server
from keycensus.model import KIND_CERTIFICATE, Inventory, SourceResult, utcnow
from keycensus.triage import queue

from .conftest import make_asset

PAST = datetime(2020, 1, 1, tzinfo=UTC)


def _cert(name, **kw):
    kw.setdefault("source_type", "pem")
    return make_asset(kind=KIND_CERTIFICATE, name=name, native_id=name, algorithm="RSA", key_size=2048,
                      expires=PAST, **kw)  # fmt: skip


def test_classify():
    cases = [
        (_cert("root", location="/etc/ssl/certs/Old_Root.pem", extra={"is_ca": True}), "os-vendor"),
        (_cert("mine", location="/usr/local/share/ca-certificates/corp-root.crt", extra={"is_ca": True}), "you"),
        (_cert("jdk", location="/usr/lib/jvm/java-17/lib/security/cacerts"), "product-vendor"),
        (_cert("certifi", location="/app/.venv/lib/python3.12/site-packages/certifi/cacert.pem"), "product-vendor"),
        (_cert("R3", source_type="tls", subject="C=US, O=Let's Encrypt, CN=R3", extra={"is_ca": True}), "public-ca"),
        (_cert("corp", source_type="adcs", subject="CN=DigiCert lookalike", extra={"is_ca": True}), "you"),
        (_cert("int", source_type="tls", subject="CN=Corp Issuing CA 2", extra={"is_ca": True}), "you"),
        (_cert("leaf", source_type="tls", subject="CN=www.example.com", issuer="O=DigiCert Inc"), "you"),
        (make_asset(name="aws/s3", extra={"key_manager": "AWS"}), "product-vendor"),
        (make_asset(name="cmk", extra={"key_manager": "CUSTOMER"}), "you"),
    ]
    for asset, want in cases:
        assert classify(asset)[0] == want, asset.name
    assert "OS update" in classify(cases[0][0])[1]
    assert classify(cases[6][0], ["Corp Issuing"])[0] == "public-ca"


def _inv():
    assets = [_cert("root", location="/etc/ssl/certs/Old_Root.pem", extra={"is_ca": True}),
              _cert("app.example.com", location="/etc/app/tls.pem")]  # fmt: skip
    inv = Inventory(generated_at=utcnow(), sources=[SourceResult(name="t", type="pem", assets=assets)],
                    policy_name="default")  # fmt: skip
    inv.findings = evaluate(inv.assets, Policy.default(), today=date(2026, 12, 17))
    return inv


def test_findings_say_whose_fix_and_yours_come_first():
    inv = _inv()
    expired = [f for f in inv.findings if f.rule_id == "cert-expired"]
    assert [(f.asset_name, f.fix_owner) for f in expired] == [("app.example.com", "you"), ("root", "os-vendor")]
    assert inv.findings[0].fix_owner == "you"
    c = counts(inv.findings)
    assert c["you"] > 0 and c["os-vendor"] > 0
    assert counts([f.to_dict() for f in inv.findings]) == c


def test_summary_report_triage_and_mcp(tmp_path):
    inv = _inv()
    now = _now(inv)
    assert now["title"].startswith("1 problem to fix now") and "for a public CA, the OS vendor" in now["text"]
    page = html_report.render(inv)
    assert "For someone else to fix" in page and "OS vendor" in page
    d = inv.to_dict()
    assert [p["asset"]["name"] for p in queue(d, "high", 10)] == ["app.example.com"]
    assert {p["asset"]["name"] for p in queue(d, "high", 10, everyone=True)} == {"app.example.com", "root"}
    p = tmp_path / "inventory.json"
    p.write_text(json.dumps(d, default=str))
    srv = Server(InventoryStore(p))

    def call(name, args):
        r = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return json.loads(r["result"]["content"][0]["text"])

    assert {f["asset_name"] for f in call("list_findings", {"min_severity": "high"})["findings"]} == {"app.example.com"}
    theirs = call("list_findings", {"min_severity": "high", "fix_owner": "os-vendor"})["findings"]
    assert theirs[0]["asset_name"] == "root" and "trust store" in theirs[0]["fix_owner_why"]
    assert call("summary", {})["findings_by_fix_owner"]["os-vendor"] > 0


def test_glance_tiles_count_yours_like_the_summary():
    import re

    from keycensus.exporters import html_report

    page = html_report.render(_inv())
    tiles = re.search(r"<h2>At a glance</h2>(.*?)</div>\s*</div>\s*\n\s*<h2", page, re.S).group(1)
    critical = re.search(r'<div class="n">(\d+)</div><div class="l">critical(.*?)</div>', tiles, re.S)
    assert critical.group(1) == "1"  # app.example.com's expired certificate; the root's is the OS vendor's
    assert "+1 for others to fix" in critical.group(2)
