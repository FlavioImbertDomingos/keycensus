"""Tickets in Jira and ServiceNow, one per finding; CSV and OSCAL POA&M exports."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, date, datetime

import pytest
import responses
from click.testing import CliRunner

from keycensus.analysis.policy import Policy, evaluate
from keycensus.audit import AuditLog
from keycensus.cli import main
from keycensus.model import KIND_CERTIFICATE, KIND_KEY, Inventory, SourceResult
from keycensus.tickets import TicketError, export_csv, export_oscal, fingerprint, plan, sync, wanted

from .conftest import make_asset

JIRA = "https://acme.atlassian.net"
SN = "https://acme.service-now.com"


def _d():
    assets = [
        make_asset(name="legacy-3des", native_id="1", kind=KIND_KEY, algorithm="3DES", key_size=192,
                   key_type="secret-key", source="x"),
        make_asset(name="old.example.com", native_id="2", kind=KIND_CERTIFICATE, algorithm="RSA", key_size=2048,
                   expires=datetime(2026, 1, 1, tzinfo=UTC), source="x"),
    ]  # fmt: skip
    inv = Inventory(generated_at=datetime(2026, 12, 17, tzinfo=UTC), sources=[SourceResult(name="x", type="t",
                    assets=assets)], policy_name="default")  # fmt: skip
    inv.findings = evaluate(inv.assets, Policy.default(), today=date(2026, 12, 17))
    return json.loads(json.dumps(inv.to_dict(), default=str))


def test_one_ticket_per_finding_and_closes_only_after_a_complete_scan():
    d = _d()
    want = wanted(d)
    assert {f["rule_id"] for f in want} == {"weak-algorithm", "cert-expired"}
    fps = {fingerprint(f) for f in want}
    gone = {"key": "SEC-9"}
    p = plan(d, {next(iter(fps)): {"key": "SEC-1"}, "deadbeefdeadbeef": gone})
    assert len(p.create) == 1 and p.unchanged == 1
    assert p.close == [{"key": "SEC-9", "fingerprint": "deadbeefdeadbeef"}]
    d["summary"]["scan_status"] = "partial"
    p = plan(d, {"deadbeefdeadbeef": gone})
    assert p.close == [] and p.held[0]["key"] == "SEC-9" and "partial" in p.held[0]["why"]
    assert fingerprint({"rule_id": "a", "asset_id": "b"}) == fingerprint({"rule_id": "a", "asset_id": "b"})


@responses.activate
def test_jira_dry_run_apply_and_no_duplicates(tmp_path, monkeypatch):
    monkeypatch.setenv("JIRA_TOKEN", "t0ken")
    d = _d()
    cfg = {"system": "jira", "url": JIRA, "project": "SEC", "username": "svc@acme.com", "token_env": "JIRA_TOKEN"}
    responses.get(
        f"{JIRA}/rest/api/3/search/jql",
        json={
            "issues": [{"key": "SEC-9", "fields": {"labels": ["keycensus", "keycensus-deadbeefdeadbeef"]}}],
            "isLast": True,
        },
    )
    dry = sync(d, cfg)
    assert len(dry["create"]) == 2 and dry["close"][0]["key"] == "SEC-9" and dry["created"] == []
    assert [c.request.method for c in responses.calls] == ["GET"]  # a dry run only reads

    responses.post(f"{JIRA}/rest/api/2/issue", json={"key": "SEC-10"})
    responses.get(
        f"{JIRA}/rest/api/2/issue/SEC-9/transitions",
        json={"transitions": [{"id": "31", "name": "Done"}, {"id": "11", "name": "In Progress"}]},
    )
    responses.post(f"{JIRA}/rest/api/2/issue/SEC-9/comment", json={})
    responses.post(f"{JIRA}/rest/api/2/issue/SEC-9/transitions", status=204)
    audit = AuditLog(tmp_path / "audit.jsonl")
    res = sync(d, cfg, apply=True, audit=audit)
    assert [c["key"] for c in res["created"]] == ["SEC-10", "SEC-10"] and res["closed"][0]["key"] == "SEC-9"
    sent = [json.loads(c.request.body) for c in responses.calls if c.request.url.endswith("/rest/api/2/issue")]
    labels = sent[0]["fields"]["labels"]
    assert (
        labels[0] == "keycensus"
        and labels[1].startswith("keycensus-")
        and sent[0]["fields"]["project"] == {"key": "SEC"}
    )
    assert "keycensus closes this ticket" in sent[0]["fields"]["description"]
    assert sent[0]["fields"]["priority"]["name"] in ("Highest", "High")
    trans = [json.loads(c.request.body) for c in responses.calls if c.request.url.endswith("SEC-9/transitions")
             and c.request.method == "POST"]  # fmt: skip
    assert trans == [{"transition": {"id": "31"}}]
    events = [json.loads(x)["event"] for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events.count("ticket_created") == 2 and events.count("ticket_closed") == 1
    assert responses.calls[1].request.headers["Authorization"].startswith("Basic ")

    responses.replace(responses.GET, f"{JIRA}/rest/api/3/search/jql", json={"issues": [
        {"key": f"SEC-{i}", "fields": {"labels": ["keycensus", f"keycensus-{fingerprint(f)}"]}}
        for i, f in enumerate(wanted(d))], "isLast": True})  # fmt: skip
    again = sync(d, cfg)
    assert again["create"] == [] and again["close"] == [] and again["unchanged"] == 2


@responses.activate
def test_jira_missing_transition_is_an_error_not_a_guess(monkeypatch):
    monkeypatch.setenv("T", "x")
    d = _d()
    d["findings"] = []
    cfg = {"system": "jira", "url": "https://jira.acme.internal", "project": "SEC", "token_env": "T"}
    responses.get(
        "https://jira.acme.internal/rest/api/2/search",
        json={"issues": [{"key": "SEC-9", "fields": {"labels": ["keycensus-deadbeefdeadbeef"]}}], "total": 1},
    )
    responses.get("https://jira.acme.internal/rest/api/2/issue/SEC-9/transitions",
                  json={"transitions": [{"id": "5", "name": "Resolve"}]})  # fmt: skip
    res = sync(d, cfg, apply=True)
    assert res["closed"] == [] and "no transition named 'done'" in res["errors"][0]
    assert responses.calls[0].request.headers["Authorization"] == "Bearer x"  # server/DC personal token


@responses.activate
def test_servicenow(monkeypatch):
    monkeypatch.setenv("SN_PASSWORD", "pw")
    d = _d()
    cfg = {"system": "servicenow", "url": SN, "username": "svc", "password_env": "SN_PASSWORD",
           "assignment_group": "Crypto Ops"}  # fmt: skip
    responses.get(
        f"{SN}/api/now/table/incident",
        json={"result": [{"sys_id": "abc", "number": "INC0001", "correlation_id": "keycensus:deadbeefdeadbeef"}]},
    )
    responses.post(f"{SN}/api/now/table/incident", json={"result": {"number": "INC0002"}})
    responses.patch(f"{SN}/api/now/table/incident/abc", json={"result": {}})
    res = sync(d, cfg, apply=True)
    assert len(res["created"]) == 2 and res["closed"] == [{"key": "INC0001", "fingerprint": "deadbeefdeadbeef"}]
    q = responses.calls[0].request.url
    assert "correlation_idSTARTSWITHkeycensus" in q and "active%3Dtrue" in q
    rec = json.loads(next(c.request.body for c in responses.calls if c.request.method == "POST"))
    assert rec["correlation_id"].startswith("keycensus:") and rec["assignment_group"] == "Crypto Ops"
    patch = json.loads(next(c.request.body for c in responses.calls if c.request.method == "PATCH"))
    assert patch["state"] == "6" and "complete scan" in patch["close_notes"]


def test_config_errors(monkeypatch):
    with pytest.raises(TicketError, match="jira or servicenow"):
        sync(_d(), {"system": "trello", "url": JIRA})
    with pytest.raises(TicketError, match="https"):
        sync(_d(), {"system": "servicenow", "url": "http://sn", "token": "x"})
    with pytest.raises(TicketError, match="token_env"):
        sync(_d(), {"system": "servicenow", "url": SN})


def test_csv_and_oscal_exports(tmp_path):
    d = _d()
    rows = list(csv.DictReader(io.StringIO(export_csv(d))))
    assert {r["rule_id"] for r in rows} >= {"weak-algorithm", "cert-expired"}
    assert all(len(r["fingerprint"]) == 16 for r in rows) and rows[0]["due"]
    doc = export_oscal(d, "high")["plan-of-action-and-milestones"]
    assert doc["metadata"]["oscal-version"] == "1.1.2" and len(doc["poam-items"]) == len(doc["risks"]) == 2
    risk = doc["risks"][0]
    assert risk["status"] == "open" and risk["deadline"].endswith("T23:59:59Z")
    assert doc["poam-items"][0]["related-risks"][0]["risk-uuid"] == risk["uuid"]
    assert export_oscal(d, "high") == export_oscal(d, "high")  # stable UUIDs

    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(d))
    r = CliRunner().invoke(main, ["tickets", "export", "-i", str(path), "-f", "oscal", "--min-severity", "high"])
    assert r.exit_code == 0 and json.loads(r.output)["plan-of-action-and-milestones"]["risks"]
    cfg = tmp_path / "k.yml"
    cfg.write_text("sources:\n  - {name: c, type: pem, paths: [/nonexistent]}\n")
    r = CliRunner().invoke(main, ["tickets", "sync", "-c", str(cfg), "-i", str(path)])
    assert r.exit_code != 0 and "no tickets: block" in r.output
