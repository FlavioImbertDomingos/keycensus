"""Triage: remediation plans from an inventory, with no model and no network."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from keycensus.cli import main
from keycensus.collectors import build
from keycensus.mcp_server import InventoryStore, Server
from keycensus.triage import TriageError, plan_for, queue, render_markdown

from .conftest import source


def _f(rule, sev, aid, name, **kw):
    return {"rule_id": rule, "severity": sev, "title": kw.get("title", rule), "detail": kw.get("detail", ""),
            "remediation": kw.get("remediation", f"fix {rule}"), "asset_id": aid, "asset_name": name,
            "source": "s", "controls": kw.get("controls", []), "verified": kw.get("verified", True)}  # fmt: skip


@pytest.fixture
def inv():
    assets = [
        {"id": "kc-kek", "name": "payments-kek", "kind": "key", "display_algorithm": "RSA-2048", "source": "aws",
         "source_type": "aws-kms", "location": "arn:aws:kms:eu-west-1:1:key/a", "applications": ["payments-api"],
         "used_by": [{"type": "principal", "id": "role/payments-api"}, {"type": "principal", "id": "role/batch"}],
         "observed_use": [{"principals": [{"id": "role/payments-api", "events": 4, "denied": 0},
                                          {"id": "user/jdoe", "events": 1, "denied": 1}]}],
         "extra": {}},
        {"id": "kc-kek2", "name": "payments-kek", "kind": "key", "display_algorithm": "RSA-2048",
         "source": "files", "location": "/etc/app/kek.pem", "applications": [], "extra": {}},
        {"id": "kc-web", "name": "www.example.com", "kind": "certificate", "display_algorithm": "EC-P-256",
         "source": "tls", "expires": "2027-01-04T00:00:00Z", "applications": [], "extra": {}},
        {"id": "kc-md5", "name": "MD5 in repo", "kind": "algorithm", "display_algorithm": "MD5", "source": "code",
         "applications": [], "extra": {"codeowners": ["@org/payments"],
                                       "occurrences": [{"file": "src/a.py", "line": 3}]}},
        {"id": "kc-dsa", "name": "old-dsa", "kind": "key", "display_algorithm": "DSA-1024", "source": "files",
         "applications": [], "extra": {}},
    ]  # fmt: skip
    findings = [
        _f("key-exportable", "medium", "kc-kek", "payments-kek"),
        _f("quantum-vulnerable-encryption", "medium", "kc-kek", "payments-kek", controls=["NIST-IR-8547"]),
        _f("quantum-vulnerable-encryption", "medium", "kc-kek2", "payments-kek"),
        _f("cert-expiring-soon", "medium", "kc-web", "www.example.com", title="Certificate expires in 18 days"),
        _f("chrome-p256-ca", "high", "kc-web", "www.example.com"),
        _f("weak-hash", "medium", "kc-md5", "MD5 in repo"),
        _f("weak-algorithm", "critical", "kc-dsa", "old-dsa"),
        _f("unlinked-asset", "info", "kc-dsa", "old-dsa"),
    ]
    return {
        "generated_at": "2026-12-17T16:00:00Z", "policy": "default@2026.12.5", "assets": assets,
        "findings": findings,
        "applications": [{"name": "payments-api", "owner": "payments team", "asset_ids": ["kc-kek"]}],
        "identities": [{"asset_ids": ["kc-kek", "kc-kek2"], "observations": [
            {"asset_id": "kc-kek", "source": "aws"}, {"asset_id": "kc-kek2", "source": "files",
                                                      "location": "/etc/app/kek.pem"}]}],
        "relationships": [{"from": "kc-web", "to": "kc-kek2", "type": "signed-by"}],
        "executive": {"milestones": [
            {"id": "now", "date": "2025-03-31", "title": "Broken or disallowed crypto", "asset_ids": ["kc-dsa"]},
            {"id": "key-establishment-2030", "date": "2030-12-31", "title": "Post-quantum key establishment",
             "asset_ids": ["kc-kek", "kc-kek2"]}]},
    }  # fmt: skip


def test_a_plan_names_owner_blast_radius_due_date_and_steps(inv):
    p = plan_for(inv, "kc-kek")
    assert p["priority"] == "P3" and p["owners"] == [{"owner": "payments team", "from": "application payments-api"}]
    b = p["blast_radius"]
    assert b["applications"] == ["payments-api"] and b["authorised_consumers"] == ["role/batch", "role/payments-api"]
    assert b["observed_callers"] == ["role/payments-api"]  # a caller that was only refused is not a user
    assert b["same_key_or_certificate_elsewhere"] == [{"asset_id": "kc-kek2", "source": "files",
                                                       "location": "/etc/app/kek.pem"}]  # fmt: skip
    assert p["due"] == {"date": "2030-12-31", "why": "Post-quantum key establishment"}
    assert p["related"] == [{"rule_id": "quantum-vulnerable-encryption", "other_assets": 1,
                             "examples": ["payments-kek"]}]  # fmt: skip
    assert p["steps"][0].startswith("Agree a change window") and "1 other place" in p["steps"][1]
    assert "fix key-exportable" in p["steps"] and p["done_when"].endswith("on kc-kek.")
    body = p["ticket"]["body"]
    assert p["ticket"]["title"] == "[P3] payments-kek: key-exportable"
    assert "payments team (from application payments-api)" in body and "1 other copies" in body


def test_due_dates_come_from_expiry_chrome_and_severity(inv):
    web = plan_for(inv, "kc-web")
    assert web["due"]["date"] == "2026-12-17"  # high (chrome-p256-ca) beats both dates
    inv["findings"] = [f for f in inv["findings"] if f["rule_id"] != "chrome-p256-ca"]
    assert plan_for(inv, "kc-web")["due"] == {"date": "2027-01-04", "why": "the certificate expires"}
    assert plan_for(inv, "kc-web")["blast_radius"]["related_assets"] == [
        {"relation": "signed-by", "asset_id": "kc-kek2", "name": "payments-kek"}]  # fmt: skip


def test_owner_from_codeowners_and_code_locations(inv):
    p = plan_for(inv, "kc-md5")
    assert p["owners"] == [{"owner": "@org/payments", "from": "CODEOWNERS"}]
    assert p["blast_radius"]["code_locations"] == ["src/a.py:3"] and "`src/a.py:3`" in p["ticket"]["body"]


def test_no_owner_is_said_plainly(inv):
    p = plan_for(inv, "kc-dsa")
    assert not p["owner_known"] and p["steps"][0].startswith("Find the owner")
    assert "Owner:** unknown" in p["ticket"]["body"]


def test_queue_orders_by_severity_then_reach_and_is_deterministic(inv):
    ids = [p["asset"]["id"] for p in queue(inv, "medium", 10)]
    assert ids == ["kc-dsa", "kc-web", "kc-kek", "kc-md5", "kc-kek2"]  # then fewer findings, then name
    assert [p["asset"]["id"] for p in queue(inv, "high", 10)] == ["kc-dsa", "kc-web"]
    assert len(queue(inv, "medium", 2)) == 2
    assert json.dumps(queue(inv, "medium", 10)) == json.dumps(queue(inv, "medium", 10))
    assert render_markdown([]) == "Nothing to triage at this severity.\n"


def test_unknown_asset(inv):
    with pytest.raises(TriageError):
        plan_for(inv, "kc-nope")


def test_code_collector_records_codeowners(tmp_path):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "CODEOWNERS").write_text("* @org/all\n/payments/ @org/payments @alice\n")
    (tmp_path / "payments").mkdir()
    (tmp_path / "payments" / "a.py").write_text("import hashlib\nh = hashlib.md5(b)\n")
    (tmp_path / "b.py").write_text("import hashlib\nh = hashlib.sha1(b)\n")
    r = build(source("repo", "code", paths=[str(tmp_path)])).run()
    by = {a.algorithm: a for a in r.assets}
    assert by["MD5"].extra["codeowners"] == ["@alice", "@org/payments"]
    assert by["SHA-1"].extra["codeowners"] == ["@org/all"]


def test_cli_and_mcp(inv, tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inv))
    r = CliRunner().invoke(main, ["triage", "-i", str(path)])
    assert r.exit_code == 0, r.output
    assert r.output.startswith("## [P1] old-dsa") and "## [P2] www.example.com" in r.output
    r = CliRunner().invoke(main, ["triage", "-i", str(path), "--asset", "kc-kek", "-f", "json"])
    assert r.exit_code == 0 and json.loads(r.output)[0]["asset"]["id"] == "kc-kek"
    r = CliRunner().invoke(main, ["triage", "-i", str(path), "--asset", "kc-nope"])
    assert r.exit_code != 0 and "no asset" in r.output

    srv = Server(InventoryStore(path))
    tools = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    t = next(t for t in tools if t["name"] == "triage")
    assert t["annotations"]["readOnlyHint"] is True and len(tools) == 11
    out = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "triage", "arguments": {"asset_id": "kc-md5"}}})["result"]  # fmt: skip
    body = json.loads(out["content"][0]["text"])
    assert body["count"] == 1 and body["plans"][0]["owners"][0]["owner"] == "@org/payments"
    bad = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "triage", "arguments": {"asset_id": "kc-nope"}}})["result"]  # fmt: skip
    assert bad["isError"] is True
