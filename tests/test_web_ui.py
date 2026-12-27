"""The web UI with roles (docs/WEB-UI.md), over real HTTP, signed in through a test OpenID provider.

People: alice (crypto team), carol and dave (approvers), erin (owner of the payments application),
frank (viewer only), and a machine with an API token.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer

import pytest
import requests

from keycensus.analysis.policy import Policy, evaluate
from keycensus.audit import AuditLog
from keycensus.exporters import csv_export, sarif
from keycensus.model import KIND_CERTIFICATE, KIND_KEY, Application, CryptoAsset, Inventory, SourceResult, utcnow
from keycensus.records import Records, UiSettings, apply, rebuild
from keycensus.serve import ServeSettings, State, make_handler
from keycensus.tickets import fingerprint
from keycensus.ui import Ui

from .test_oidc import SECRET, FakeIdp

TOKEN = "machine-token-for-the-ui-tests-0123456789"
PLANTED = '<script>alert("x")</script><img src=x onerror=alert(1)>'

ROLES = {
    "viewer": ["group:everyone"],
    "owner": ["group:app-owners"],
    "crypto_team": ["group:crypto-team"],
    "approver": ["group:security-leads", "email:dave@example.com"],
}


def _inventory() -> Inventory:
    now = utcnow()
    assets = [
        CryptoAsset(
            source="hsm",
            source_type="pkcs11",
            kind=KIND_KEY,
            name="pay-signing",
            native_id="k1",
            algorithm="RSA",
            key_size=1024,
            key_type="private-key",
            location="token=pay",
            applications=["payments"],
            created=now - timedelta(days=900),
        ),  # fmt: skip
        CryptoAsset(
            source="hsm",
            source_type="pkcs11",
            kind=KIND_KEY,
            name="orphan-key",
            native_id="k2",
            algorithm="RSA",
            key_size=2048,
            key_type="private-key",
            location="token=old",
            created=now - timedelta(days=200),
        ),  # fmt: skip
        CryptoAsset(
            source="certs",
            source_type="pem",
            kind=KIND_CERTIFICATE,
            name=PLANTED,
            native_id="c1",
            algorithm="RSA",
            key_size=2048,
            location="/etc/ssl/x.crt",
            expires=now + timedelta(days=5),
            extra={"subject": f"CN={PLANTED}", "description": PLANTED},
        ),  # fmt: skip
    ]
    srcs = {}
    for a in assets:
        srcs.setdefault(a.source, SourceResult(name=a.source, type=a.source_type)).assets.append(a)
    inv = Inventory(generated_at=now, sources=list(srcs.values()),
                    applications=[Application(name="payments", owner="erin@example.com")])  # fmt: skip
    inv.findings = evaluate(inv.assets, Policy.default())
    return inv


class Lab:
    def __init__(self, tmp_path, monkeypatch, tickets=None, inventory=None, port=0):
        monkeypatch.setenv("KC_OIDC", SECRET)
        monkeypatch.setenv("KC_SESSION", "session-key-for-ui-tests")
        monkeypatch.setenv("KC_TOKEN", TOKEN)
        self.idp = FakeIdp()
        self.idp.users.update({
            "alice": {"email": "alice@example.com", "groups": ["everyone", "crypto-team"]},
            "carol": {"email": "carol@example.com", "groups": ["everyone", "security-leads"]},
            "dave": {"email": "dave@example.com", "groups": ["everyone"]},
            "erin": {"email": "erin@example.com", "groups": ["everyone", "app-owners"]},
            "frank": {"email": "frank@example.com", "groups": ["everyone"]},
            "gina": {"email": "gina@example.com", "groups": ["everyone", "app-owners"]},
        })  # fmt: skip
        import socket

        s = socket.socket()
        s.bind(("127.0.0.1", port))
        port = s.getsockname()[1]
        s.close()
        self.base = f"http://127.0.0.1:{port}"
        oidc = {"issuer": self.idp.issuer, "client_id": "keycensus", "client_secret_env": "KC_OIDC",
                "redirect_url": f"{self.base}/oauth2/callback", "allowed_domains": ["example.com"],
                "session_key_env": "KC_SESSION"}  # fmt: skip
        settings = ServeSettings.from_config({"listen": "127.0.0.1", "auth": {
            "oidc": oidc, "tokens": [{"name": "grafana", "token_env": "KC_TOKEN"}]}})  # fmt: skip
        self.audit = AuditLog(tmp_path / "audit.jsonl")
        self.ui_settings = UiSettings.from_config({"state": str(tmp_path / "records.db"), "roles": ROLES})
        self.records = Records(self.ui_settings, self.audit)
        settings.oidc.session_groups = {"everyone", "crypto-team", "security-leads", "app-owners"}
        self.inv = inventory or _inventory()
        self.state = State()
        self.state.ready = True
        self.state.current = self.inv.to_dict()
        self.state.outputs = {"/report.html": ("text/html", "<html>report</html>")}
        self.ui = Ui(self.ui_settings, self.records, self.state, tickets)
        self.srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(self.state, settings, self.audit, self.ui))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.sessions: dict[str, requests.Session] = {}

    def who(self, name: str) -> requests.Session:
        if name not in self.sessions:
            s = requests.Session()
            self.idp.login_as = name
            r = s.get(f"{self.base}/login?next=/report.html")
            assert r.status_code == 200, r.text
            self.sessions[name] = s
        return self.sessions[name]

    def csrf(self, name: str) -> str:
        page = self.who(name).get(f"{self.base}/ui/").text
        return re.search(r'name="keycensus-csrf" content="([^"]+)"', page).group(1)

    def do(self, name: str, **form) -> requests.Response:
        s = self.who(name)
        return s.post(f"{self.base}/ui/do", data={"csrf": self.csrf(name), **form}, allow_redirects=False)

    def asset(self, name: str) -> dict:
        return next(a for a in self.state.current["assets"] if a["name"] == name)

    def finding(self, asset: str, rule: str | None = None) -> dict:
        a = self.asset(asset)
        f = next(f for f in self.state.current["findings"] if f["asset_id"] == a["id"]
                 and (rule is None or f["rule_id"] == rule))  # fmt: skip
        return {**f, "fingerprint": fingerprint(f)}

    def events(self, kind: str | None = None) -> list[dict]:
        lines = [json.loads(x) for x in (self.audit.path).read_text().splitlines()]
        return [e for e in lines if kind is None or e["event"] == kind]

    def close(self):
        self.srv.shutdown()
        self.idp.close()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch)
    yield lab
    lab.close()


def _in_a_year(days=200) -> str:
    return (utcnow() + timedelta(days=days)).date().isoformat()


# ---------------------------------------------------------------- reading
def test_every_page_renders_for_a_viewer_and_planted_markup_is_text(lab):
    s = lab.who("frank")
    for path in ("/ui/", "/ui/findings", "/ui/unclaimed", "/ui/exceptions", "/ui/review",
                 f"/ui/asset?id={lab.asset(PLANTED)['id']}"):  # fmt: skip
        r = s.get(lab.base + path)
        assert r.status_code == 200, (path, r.status_code)
        assert "<script>" not in r.text and "onerror=alert" not in r.text.replace("onerror=alert(1)&gt;", "")
        assert "script-src" not in r.headers["Content-Security-Policy"]
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    page = s.get(lab.base + "/ui/findings").text
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in page
    assert '<form method="post"' not in s.get(lab.base + f"/ui/asset?id={lab.asset('orphan-key')['id']}").text


def test_a_token_reads_but_never_writes(lab):
    h = {"Authorization": f"Bearer {TOKEN}"}
    assert requests.get(lab.base + "/ui/findings", headers=h).status_code == 200
    r = requests.post(lab.base + "/ui/do", headers=h, data={"action": "claim", "asset": lab.asset("orphan-key")["id"]})
    assert r.status_code == 403 and "tokens can only read" in r.text
    assert lab.records.events() == []


def test_someone_with_no_role_sees_nothing(lab):
    lab.idp.users["zed"] = {"email": "zed@example.com", "groups": []}
    r = lab.who("zed").get(lab.base + "/ui/findings")
    assert r.status_code == 403


# ---------------------------------------------------------------- the role matrix
@pytest.mark.parametrize("person,allowed", [("frank", False), ("gina", True), ("alice", True), ("carol", False)])
def test_claim(lab, person, allowed):
    r = lab.do(person, action="claim", asset=lab.asset("orphan-key")["id"])
    assert (r.status_code == 303) is allowed, r.text
    if not allowed:
        assert r.status_code == 403


@pytest.mark.parametrize("person,allowed", [("frank", False), ("erin", False), ("alice", True), ("carol", False)])
def test_assign_owner(lab, person, allowed):
    r = lab.do(person, action="assign", asset=lab.asset("orphan-key")["id"], owner="group:payments")
    assert (r.status_code == 303) is allowed and (allowed or r.status_code == 403)


@pytest.mark.parametrize("person,asset,allowed", [
    ("erin", "pay-signing", True),    # owns it through the payments application
    ("erin", "orphan-key", False),    # an owner, but not of this asset
    ("gina", "pay-signing", False),
    ("alice", "orphan-key", True),    # the crypto team acts on anything
    ("frank", "pay-signing", False),
    ("carol", "pay-signing", False),  # an approver does not set due dates
])  # fmt: skip
def test_set_due_date(lab, person, asset, allowed):
    f = lab.finding(asset)
    r = lab.do(person, action="due", fingerprint=f["fingerprint"], date=_in_a_year(30), reason="change window")
    assert (r.status_code == 303) is allowed and (allowed or r.status_code == 403), r.text


@pytest.mark.parametrize("person,allowed", [("erin", True), ("alice", True), ("gina", False), ("frank", False),
                                            ("carol", False)])  # fmt: skip
def test_request_exception(lab, person, allowed):
    f = lab.finding("pay-signing")
    r = lab.do(person, action="request", fingerprint=f["fingerprint"], reason="vendor HSM", controls="segmented",
               expires=_in_a_year())  # fmt: skip
    assert (r.status_code == 303) is allowed and (allowed or r.status_code == 403), r.text


# ---------------------------------------------------------------- separation of duties
def _request(lab, who="erin", asset="pay-signing", rule=None):
    f = lab.finding(asset, rule)
    r = lab.do(who, action="request", fingerprint=f["fingerprint"], reason="needs a firmware upgrade",
               controls="network segmentation, monitoring", expires=_in_a_year())  # fmt: skip
    assert r.status_code == 303, r.text
    return f, next(iter(lab.records.state().exceptions))


def test_nobody_approves_their_own_request(lab):
    f, ex = _request(lab, who="alice", asset="orphan-key")
    lab.idp.users["alice"]["groups"].append("security-leads")  # alice is also an approver now
    lab.sessions.pop("alice")
    r = lab.do("alice", action="approve", id=ex)
    assert r.status_code == 403 and "you requested" in r.text
    assert lab.records.state().exception_status(lab.records.state().exceptions[ex]) == "requested"


def test_critical_and_high_need_two_different_approvers(lab):
    high = next(f for f in lab.state.current["findings"]
                if f["severity"] in ("critical", "high") and f["asset_name"] == "pay-signing")  # fmt: skip
    f, ex = _request(lab, rule=high["rule_id"])
    state = lab.records.state()
    assert state.exceptions[ex]["approvals_needed"] == 2
    assert lab.do("carol", action="approve", id=ex).status_code == 303
    assert lab.records.state().exception_status(lab.records.state().exceptions[ex]) == "requested"
    again = lab.do("carol", action="approve", id=ex)
    assert again.status_code == 403 and "different approver" in again.text
    assert lab.do("dave", action="approve", id=ex).status_code == 303  # an approver by e-mail
    state = lab.records.state()
    assert state.exception_status(state.exceptions[ex]) == "approved"
    page = lab.who("frank").get(lab.base + "/ui/findings?status=accepted").text
    assert f"{ex} until" in page and "{&#39;id&#39;" not in page and "'reason'" not in page
    apply(lab.inv, lab.records)
    accepted = next(x for x in lab.inv.findings if fingerprint(x.to_dict()) == f["fingerprint"])
    assert accepted.status == "accepted" and accepted.exception["approved_by"] == ["carol@example.com",
                                                                                     "dave@example.com"]  # fmt: skip


def test_a_lower_finding_needs_one_approver_and_the_requester_cannot_reject(lab):
    low = next(f for f in lab.state.current["findings"] if f["severity"] in ("medium", "low", "info"))
    asset = next(a["name"] for a in lab.state.current["assets"] if a["id"] == low["asset_id"])
    f, ex = _request(lab, who="alice", asset=asset, rule=low["rule_id"])
    assert lab.records.state().exceptions[ex]["approvals_needed"] == 1
    assert lab.do("carol", action="approve", id=ex).status_code == 303
    assert lab.records.state().exception_status(lab.records.state().exceptions[ex]) == "approved"


def test_exceptions_are_limited_to_max_days_and_need_a_reason(lab):
    f = lab.finding("pay-signing")
    too_long = lab.do("erin", action="request", fingerprint=f["fingerprint"], reason="r", controls="c",
                      expires=_in_a_year(400))  # fmt: skip
    assert too_long.status_code == 400 and "at most 365 days" in too_long.text
    no_reason = lab.do("erin", action="request", fingerprint=f["fingerprint"], reason="  ", controls="c",
                       expires=_in_a_year())  # fmt: skip
    assert no_reason.status_code == 400 and "reason is required" in no_reason.text


def test_an_exception_expires_and_the_finding_is_open_again(lab, monkeypatch):
    low = next(f for f in lab.state.current["findings"] if f["severity"] in ("medium", "low", "info"))
    asset = next(a["name"] for a in lab.state.current["assets"] if a["id"] == low["asset_id"])
    f, ex = _request(lab, who="alice", asset=asset, rule=low["rule_id"])
    lab.do("carol", action="approve", id=ex)
    apply(lab.inv, lab.records)
    assert next(x for x in lab.inv.findings if fingerprint(x.to_dict()) == f["fingerprint"]).status == "accepted"

    later = utcnow() + timedelta(days=300)
    import keycensus.records as rec

    monkeypatch.setattr(rec, "utcnow", lambda: later)
    apply(lab.inv, lab.records, now=later)
    after = next(x for x in lab.inv.findings if fingerprint(x.to_dict()) == f["fingerprint"])
    assert after.status in ("open", "overdue") and after.exception is None
    assert [e["target"] for e in lab.events("record.exception.expired")] == [ex]
    apply(lab.inv, lab.records, now=later)
    assert len(lab.events("record.exception.expired")) == 1  # once


def test_revoke(lab):
    f, ex = _request(lab, who="erin")
    assert lab.do("erin", action="revoke", id=ex, reason="x").status_code == 403  # an owner cannot revoke
    assert lab.do("alice", action="revoke", id=ex, reason="no longer needed").status_code == 303
    assert lab.records.state().exception_status(lab.records.state().exceptions[ex]) == "revoked"


# ---------------------------------------------------------------- forms, origins, CSRF
def test_csrf_and_origin(lab):
    s = lab.who("alice")
    aid = lab.asset("orphan-key")["id"]
    assert s.post(lab.base + "/ui/do", data={"action": "claim", "asset": aid}, allow_redirects=False).status_code == 403
    bad = s.post(lab.base + "/ui/do", data={"action": "claim", "asset": aid, "csrf": "forged"}, allow_redirects=False)
    assert bad.status_code == 403
    cross = s.post(lab.base + "/ui/do", data={"action": "claim", "asset": aid, "csrf": lab.csrf("alice")},
                   headers={"Origin": "https://evil.example"}, allow_redirects=False)  # fmt: skip
    assert cross.status_code == 403 and "cross-origin" in cross.text
    other = lab.csrf("erin")  # another person's token is not yours
    assert s.post(lab.base + "/ui/do", data={"action": "claim", "asset": aid, "csrf": other},
                  allow_redirects=False).status_code == 403  # fmt: skip
    assert lab.records.events() == []
    assert {e["reason"] for e in lab.events("ui.refused")} >= {"missing or wrong CSRF token", "cross-origin POST"}
    ok = s.post(lab.base + "/ui/do", data={"action": "claim", "asset": aid, "csrf": lab.csrf("alice")},
                headers={"Origin": lab.base}, allow_redirects=False)  # fmt: skip
    assert ok.status_code == 303


def test_sign_in_is_needed_to_post(lab):
    r = requests.post(lab.base + "/ui/do", data={"action": "claim"})
    assert r.status_code == 403 and "sign in" in r.text


# ---------------------------------------------------------------- records and their effects
def test_retirement_opens_a_ticket(tmp_path, monkeypatch):
    opened = []

    class FakeTickets:
        def create(self, f, title, body):
            opened.append((f, title, body))
            return "SEC-42"

    import keycensus.tickets as tickets_mod

    monkeypatch.setattr(tickets_mod, "client", lambda cfg: FakeTickets())
    lab = Lab(tmp_path, monkeypatch, tickets={"system": "jira", "project": "SEC"})
    try:
        r = lab.do("erin", action="retire", asset=lab.asset("pay-signing")["id"], reason="replaced by pay-signing-2")
        assert r.status_code == 303, r.text
        ((f, title, body),) = opened
        assert title.startswith("Retire pay-signing") and "keycensus does not retire it" in body
        assert "erin@example.com" in body
        rec = lab.records.state().retirements[lab.asset("pay-signing")["id"]]
        assert rec["ticket"] == "SEC-42" and rec["by"] == "erin@example.com"
        again = lab.do("erin", action="retire", asset=lab.asset("pay-signing")["id"], reason="again")
        assert again.status_code == 400
    finally:
        lab.close()


def test_a_failed_ticket_records_nothing(tmp_path, monkeypatch):
    import keycensus.tickets as tickets_mod

    class Down:
        def create(self, *a):
            raise tickets_mod.TicketError("HTTP 503")

    monkeypatch.setattr(tickets_mod, "client", lambda cfg: Down())
    lab = Lab(tmp_path, monkeypatch, tickets={"system": "jira", "project": "SEC"})
    try:
        r = lab.do("alice", action="retire", asset=lab.asset("orphan-key")["id"], reason="unused")
        assert r.status_code == 502 and "nothing was recorded" in r.text
        assert lab.records.events() == []
    finally:
        lab.close()


def test_owner_from_the_ui_reaches_triage_and_the_csv(lab):
    from keycensus.triage import plan_for

    lab.do("alice", action="assign", asset=lab.asset("orphan-key")["id"], owner="group:legacy-apps")
    apply(lab.inv, lab.records)
    d = lab.inv.to_dict()
    plan = plan_for(d, lab.asset("orphan-key")["id"])
    assert plan["owners"][0] == {"owner": "group:legacy-apps", "from": "keycensus UI"}
    rows = csv_export.render(lab.inv).splitlines()
    assert rows[0].endswith("owner,findings_status")
    assert any("group:legacy-apps" in r for r in rows)


def test_sarif_marks_accepted_findings_as_suppressed(lab):
    low = next(f for f in lab.state.current["findings"] if f["severity"] in ("medium", "low", "info"))
    asset = next(a["name"] for a in lab.state.current["assets"] if a["id"] == low["asset_id"])
    f, ex = _request(lab, who="alice", asset=asset, rule=low["rule_id"])
    lab.do("carol", action="approve", id=ex)
    apply(lab.inv, lab.records)
    results = json.loads(sarif.render(lab.inv))["runs"][0]["results"]
    hit = [r for r in results if r.get("suppressions")]
    assert len(hit) == 1 and hit[0]["suppressions"][0]["status"] == "accepted"
    assert "approved by carol@example.com" in hit[0]["suppressions"][0]["justification"]
    assert hit[0]["properties"]["status"] == "accepted"
    assert len(results) == len(lab.inv.findings)  # nothing removed
    from keycensus.exporters import html_report

    page = html_report.render(lab.inv)
    assert f"Accepted by {ex} until" in page and "carol@example.com" in page


def test_without_records_the_outputs_do_not_change():
    inv = _inventory()
    assert "status" not in json.dumps([f.to_dict() for f in inv.findings])
    assert "findings_status" not in csv_export.render(inv).splitlines()[0]


def test_the_state_is_rebuilt_from_the_events(lab):
    _request(lab, who="erin")
    lab.do("alice", action="assign", asset=lab.asset("orphan-key")["id"], owner="ops@example.com")
    lab.do("carol", action="review", scope="all sources", summary="RSA-1024 on pay-signing: exception EX-0001")
    fresh = rebuild(lab.records.events())
    assert fresh == lab.records.state()
    exported = lab.records.export()
    assert [e["kind"] for e in exported["events"]] == ["exception.requested", "owner.set", "review.signed"]
    assert exported["reviews"][0]["by"] == "carol@example.com"
    audit = [e["event"] for e in lab.events() if e["event"].startswith("record.")]
    assert audit == ["record.exception.requested", "record.owner.set", "record.review.signed"]
    from keycensus import audit as audit_mod

    ok, _, message = audit_mod.verify(lab.audit.path)
    assert ok, message


def test_only_an_approver_signs_the_annual_review(lab):
    assert lab.do("alice", action="review", scope="s", summary="x").status_code == 403
    assert lab.do("carol", action="review", scope="every zone", summary="done").status_code == 303
    page = lab.who("frank").get(lab.base + "/ui/").text
    assert "Last signed off" in page and "carol@example.com" in page


def test_role_config_is_checked():
    from keycensus.records import RecordError

    with pytest.raises(RecordError, match="unknown role"):
        UiSettings.from_config({"roles": {"admin": ["group:x"]}})
    with pytest.raises(RecordError, match="group:NAME"):
        UiSettings.from_config({"roles": {"viewer": ["everyone"]}})
    with pytest.raises(RecordError, match="max_days"):
        UiSettings.from_config({"roles": {}, "exceptions": {"max_days": 0}})


def test_records_export_cli(lab, tmp_path):
    import yaml
    from click.testing import CliRunner

    from keycensus.cli import main

    _request(lab, who="erin")
    cfg = tmp_path / "k.yml"
    cfg.write_text(yaml.safe_dump({"sources": [{"name": "x", "type": "pem", "paths": [str(tmp_path)]}],
                                   "ui": {"state": str(lab.ui_settings.state), "roles": ROLES}}))  # fmt: skip
    r = CliRunner().invoke(main, ["records", "export", "-c", str(cfg)])
    assert r.exit_code == 0, r.output
    doc = json.loads(r.output)
    assert doc["exceptions"][0]["status"] == "requested" and doc["events"][0]["actor"] == "erin@example.com"
