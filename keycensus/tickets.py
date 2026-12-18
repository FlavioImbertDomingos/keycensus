"""Tickets in Jira or ServiceNow, one per finding, and a CSV and OSCAL POA&M export for GRC tools.

    tickets:
      system: jira                          # or servicenow
      url: https://example.atlassian.net
      project: SEC                          # jira: project key
      issue_type: Task                      # jira
      username: svc-keycensus@example.com
      token_env: JIRA_TOKEN                 # or token_file, token_vault, token_aws_secret, ... (docs/SECRETS.md)
      done_transition: Done                 # jira: the transition that closes an issue
      # servicenow: table (default incident), assignment_group, close_fields
      min_severity: high                    # which findings get a ticket
      fix_owner: you                        # yours only, by default (docs/POLICY.md#who-can-fix-it)
      labels: [keycensus]

`keycensus tickets sync` compares the open findings with the open tickets keycensus made before and prints
what it would create and close. Nothing is written without `--apply`: that flag is the approval, and every
write is recorded in the audit log when one is configured.

- A ticket's identity is the finding's fingerprint, a hash of the rule and the asset id. Jira carries it as
  the label `keycensus-<fingerprint>`, ServiceNow as `correlation_id` `keycensus:<fingerprint>`, and keycensus
  searches for it before creating anything, so a finding never gets two tickets.
- A ticket is closed only when its finding is gone from a complete scan. A partial or failed scan, or a
  finding carried forward from a source it could not reach, closes nothing: those tickets are held.
- keycensus never edits, reassigns or reopens a ticket a person has worked on; it creates and closes.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

import requests

from . import secrets
from .model import SCAN_COMPLETE

log = logging.getLogger(__name__)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
JIRA_PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}
SN_URGENCY = {"critical": "1", "high": "1", "medium": "2", "low": "3", "info": "3"}
SN_IMPACT = {"critical": "1", "high": "2", "medium": "2", "low": "3", "info": "3"}
NAMESPACE = uuid.UUID("5d0f4a4e-6b1c-4c33-9a0e-6b6579636e73")  # keycensus: stable UUIDs for OSCAL
TIMEOUT = 30


class TicketError(RuntimeError):
    pass


def fingerprint(f: dict[str, Any]) -> str:
    return hashlib.sha256(f"{f.get('rule_id')}|{f.get('asset_id')}".encode()).hexdigest()[:16]


def wanted(d: dict[str, Any], min_severity: str = "high", fix_owner: str = "you") -> list[dict[str, Any]]:
    """The findings that should have an open ticket."""
    cut = SEVERITY_RANK.get(min_severity, 1)
    return [f for f in d.get("findings") or []
            if SEVERITY_RANK.get(f.get("severity"), 9) <= cut
            and (fix_owner == "anyone" or (f.get("fix_owner") or "you") == fix_owner)]  # fmt: skip


def _ticket_text(d: dict[str, Any], f: dict[str, Any], plans: dict[str, dict]) -> tuple[str, str]:
    from .triage import plan_for  # noqa: PLC0415

    aid = f.get("asset_id")
    if aid not in plans:
        try:
            plans[aid] = plan_for(d, aid)
        except ValueError:
            plans[aid] = {}
    p = plans[aid]
    title = f"[{f.get('severity')}] {f.get('asset_name')}: {f.get('title')}"[:250]
    head = [f"keycensus finding `{f.get('rule_id')}` on `{aid}` (fingerprint {fingerprint(f)}).",
            f"{f.get('detail') or ''}", ""]  # fmt: skip
    body = "\n".join(head) + ((p.get("ticket") or {}).get("body") or f.get("remediation") or "")
    body += ("\n\nkeycensus closes this ticket when a complete scan no longer reports the finding. Do not change "
             f"the label or correlation id keycensus-{fingerprint(f)}.")  # fmt: skip
    return title, body


@dataclass
class Plan:
    create: list[dict[str, Any]] = field(default_factory=list)  # findings
    close: list[dict[str, Any]] = field(default_factory=list)  # existing tickets
    held: list[dict[str, Any]] = field(default_factory=list)  # existing tickets kept open: scan could not tell
    unchanged: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"create": [{"fingerprint": fingerprint(f), "severity": f.get("severity"), "rule_id": f.get("rule_id"),
                            "asset": f.get("asset_name")} for f in self.create],
                "close": self.close, "held": self.held, "unchanged": self.unchanged}  # fmt: skip


def plan(d: dict[str, Any], existing: dict[str, dict[str, Any]], min_severity: str = "high",
         fix_owner: str = "you") -> Plan:  # fmt: skip
    """What to create and close. `existing` maps fingerprint -> {key, ...} for keycensus's open tickets."""
    want = {fingerprint(f): f for f in wanted(d, min_severity, fix_owner)}
    status = (d.get("summary") or {}).get("scan_status") or d.get("status")
    complete = status == SCAN_COMPLETE
    all_open = {fingerprint(f) for f in d.get("findings") or []}
    unverified = {fingerprint(f) for f in d.get("findings") or [] if f.get("verified") is False}
    p = Plan()
    for fp, f in want.items():
        if fp in existing:
            p.unchanged += 1
        else:
            p.create.append(f)
    for fp, t in existing.items():
        if fp in want:
            continue
        if fp in all_open or fp in unverified:
            p.unchanged += 1  # still open, just outside this filter now: leave it alone
        elif complete:
            p.close.append({**t, "fingerprint": fp})
        else:
            p.held.append({**t, "fingerprint": fp, "why": f"the scan is {status}, so it cannot show the fix"})
    return p


class _Client:
    def __init__(self, cfg: dict[str, Any], session: requests.Session | None = None):
        self.cfg = cfg
        self.url = str(cfg.get("url") or "").rstrip("/")
        if not self.url.startswith("https://") and not cfg.get("allow_http"):
            raise TicketError("tickets.url must be https:// (set allow_http: true only for a local test server)")
        self.s = session or requests.Session()
        user = cfg.get("username")
        token = secrets.resolve(cfg, "token", owner="tickets", required=False) or secrets.resolve(
            cfg, "password", owner="tickets", required=False
        )
        if not token:
            raise TicketError("tickets needs token_env, token_file or token_vault (or password_*): see docs/TICKETS.md")
        if cfg.get("auth") == "bearer" or not user:
            self.s.headers["Authorization"] = f"Bearer {token}"
        else:
            self.s.auth = (str(user), token)
        self.s.headers.update({"Accept": "application/json", "Content-Type": "application/json"})

    def _req(self, method: str, path: str, **kw) -> Any:
        r = self.s.request(method, self.url + path, timeout=TIMEOUT, **kw)
        if r.status_code >= 400:
            raise TicketError(f"{method} {path}: HTTP {r.status_code}: {r.text[:300]}")
        return r.json() if r.content else {}


def jira_markup(md: str) -> str:
    """The Markdown of a triage ticket in Jira's wiki markup, which the v2 API stores as is."""
    import re  # noqa: PLC0415

    out = []
    for line in md.splitlines():
        m = re.match(r"^(#{1,6}) (.*)", line)
        if m:
            line = f"h{len(m[1])}. {m[2]}"
        line = re.sub(r"\*\*(.+?)\*\*", r"*\1*", line)
        line = re.sub(r"`([^`]+)`", r"{{\1}}", line)
        line = re.sub(r"^(\d+)\. ", "# ", line)
        line = re.sub(r"^- ", "* ", line)
        out.append(line)
    return "\n".join(out)


class Jira(_Client):
    def open_tickets(self) -> dict[str, dict[str, Any]]:
        jql = f'labels = "keycensus" AND statusCategory != Done AND project = "{self.cfg["project"]}"'
        out: dict[str, dict[str, Any]] = {}
        cloud = self.url.endswith(".atlassian.net")
        token = None
        start = 0
        while True:
            params: dict[str, Any] = {"jql": jql, "fields": "labels,summary,status", "maxResults": 100}
            if cloud:
                if token:
                    params["nextPageToken"] = token
                page = self._req("GET", "/rest/api/3/search/jql", params=params)
            else:
                params["startAt"] = start
                page = self._req("GET", "/rest/api/2/search", params=params)
            for issue in page.get("issues") or []:
                for lab in (issue.get("fields") or {}).get("labels") or []:
                    if lab.startswith("keycensus-"):
                        out[lab.removeprefix("keycensus-")] = {"key": issue.get("key")}
            if cloud:
                token = page.get("nextPageToken")
                if not token or page.get("isLast", True):
                    break
            else:
                start += len(page.get("issues") or [])
                if not page.get("issues") or start >= int(page.get("total") or 0):
                    break
        return out

    def create(self, f: dict[str, Any], title: str, body: str) -> str:
        labels = [*self.cfg.get("labels", ["keycensus"]), f"keycensus-{fingerprint(f)}"]
        if "keycensus" not in labels:
            labels.insert(0, "keycensus")
        fields = {"project": {"key": self.cfg["project"]}, "summary": title, "description": jira_markup(body),
                  "issuetype": {"name": self.cfg.get("issue_type", "Task")}, "labels": labels}  # fmt: skip
        if self.cfg.get("set_priority", True):
            fields["priority"] = {"name": JIRA_PRIORITY.get(f.get("severity"), "Medium")}
        return self._req("POST", "/rest/api/2/issue", json={"fields": fields})["key"]

    def close(self, t: dict[str, Any], note: str) -> None:
        key = t["key"]
        want = str(self.cfg.get("done_transition", "Done")).lower()
        trs = self._req("GET", f"/rest/api/2/issue/{key}/transitions").get("transitions") or []
        tr = next((x for x in trs if str(x.get("name", "")).lower() == want), None)
        if tr is None:
            names = ", ".join(x.get("name", "?") for x in trs)
            raise TicketError(f"{key}: no transition named {want!r} (available: {names}); set tickets.done_transition")
        self._req("POST", f"/rest/api/2/issue/{key}/comment", json={"body": note})
        self._req("POST", f"/rest/api/2/issue/{key}/transitions", json={"transition": {"id": tr["id"]}})


class ServiceNow(_Client):
    @property
    def table(self) -> str:
        return str(self.cfg.get("table", "incident"))

    def open_tickets(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        offset = 0
        while True:
            rows = self._req("GET", f"/api/now/table/{self.table}", params={
                "sysparm_query": "correlation_idSTARTSWITHkeycensus:^active=true",
                "sysparm_fields": "sys_id,number,correlation_id", "sysparm_limit": 200, "sysparm_offset": offset,
            }).get("result") or []  # fmt: skip
            for r in rows:
                out[str(r.get("correlation_id", "")).removeprefix("keycensus:")] = {
                    "key": r.get("number"),
                    "sys_id": r.get("sys_id"),
                }
            if len(rows) < 200:
                break
            offset += 200
        return out

    def create(self, f: dict[str, Any], title: str, body: str) -> str:
        rec = {"short_description": title[:160], "description": body, "correlation_id": f"keycensus:{fingerprint(f)}",
               "urgency": SN_URGENCY.get(f.get("severity"), "2"), "impact": SN_IMPACT.get(f.get("severity"), "2"),
               "category": self.cfg.get("category", "security")}  # fmt: skip
        if self.cfg.get("assignment_group"):
            rec["assignment_group"] = self.cfg["assignment_group"]
        return self._req("POST", f"/api/now/table/{self.table}", json=rec)["result"]["number"]

    def close(self, t: dict[str, Any], note: str) -> None:
        fields = dict(self.cfg.get("close_fields") or {"state": "6", "close_code": "Solved (Permanently)"})
        fields.setdefault("close_notes", note)
        fields["work_notes"] = note
        self._req("PATCH", f"/api/now/table/{self.table}/{t['sys_id']}", json=fields)


def client(cfg: dict[str, Any], session: requests.Session | None = None) -> _Client:
    system = str(cfg.get("system", "")).lower()
    if system == "jira":
        if not cfg.get("project"):
            raise TicketError("tickets: jira needs project")
        return Jira(cfg, session)
    if system == "servicenow":
        return ServiceNow(cfg, session)
    raise TicketError("tickets.system must be jira or servicenow")


def sync(d: dict[str, Any], cfg: dict[str, Any], apply: bool = False, audit: Any = None,
         session: requests.Session | None = None) -> dict[str, Any]:  # fmt: skip
    """Plan, and with `apply` carry out, the creates and closes. Returns what was (or would be) done."""
    c = client(cfg, session)
    existing = c.open_tickets()
    p = plan(d, existing, str(cfg.get("min_severity", "high")), str(cfg.get("fix_owner", "you")))
    result: dict[str, Any] = {"system": cfg.get("system"), "applied": apply, **p.to_dict(), "created": [],
                              "closed": [], "errors": []}  # fmt: skip
    if not apply:
        return result
    plans: dict[str, dict] = {}
    scanned = str(d.get("generated_at") or "")[:10]
    for f in p.create:
        title, body = _ticket_text(d, f, plans)
        try:
            key = c.create(f, title, body)
        except TicketError as exc:
            result["errors"].append(str(exc))
            continue
        result["created"].append({"key": key, "fingerprint": fingerprint(f)})
        if audit:
            audit.write("ticket_created", system=cfg.get("system"), key=key, fingerprint=fingerprint(f),
                        rule=f.get("rule_id"), asset=f.get("asset_id"))  # fmt: skip
    for t in p.close:
        note = f"keycensus: the finding is gone from the complete scan of {scanned}. Closing."
        try:
            c.close(t, note)
        except TicketError as exc:
            result["errors"].append(str(exc))
            continue
        result["closed"].append({"key": t["key"], "fingerprint": t["fingerprint"]})
        if audit:
            audit.write("ticket_closed", system=cfg.get("system"), key=t["key"], fingerprint=t["fingerprint"])
    return result


# ------------------------------------------------------------------ exports


def export_csv(d: dict[str, Any], min_severity: str = "low", fix_owner: str = "anyone") -> str:
    from .triage import plan_for  # noqa: PLC0415

    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["fingerprint", "severity", "rule_id", "title", "asset_id", "asset_name", "source", "fix_owner",
                "owner", "due", "due_why", "controls", "detail", "remediation", "verified", "policy"])  # fmt: skip
    plans: dict[str, dict] = {}
    for f in wanted(d, min_severity, fix_owner):
        aid = f.get("asset_id")
        if aid not in plans:
            try:
                plans[aid] = plan_for(d, aid)
            except ValueError:
                plans[aid] = {}
        p = plans[aid]
        owner = "; ".join(o["owner"] for o in p.get("owners") or [])
        w.writerow([fingerprint(f), f.get("severity"), f.get("rule_id"), f.get("title"), aid, f.get("asset_name"),
                    f.get("source"), f.get("fix_owner") or "you", owner, (p.get("due") or {}).get("date", ""),
                    (p.get("due") or {}).get("why", ""), " ".join(f.get("controls") or []), f.get("detail"),
                    f.get("remediation"), f.get("verified", True), f.get("policy") or ""])  # fmt: skip
    return out.getvalue()


def export_oscal(d: dict[str, Any], min_severity: str = "low", fix_owner: str = "anyone") -> dict[str, Any]:
    """An OSCAL 1.1.2 plan of action and milestones: one risk and one POA&M item per finding."""
    from . import __version__  # noqa: PLC0415
    from .triage import plan_for  # noqa: PLC0415

    scanned = str(d.get("generated_at") or "")
    risks, items, plans = [], [], {}
    for f in wanted(d, min_severity, fix_owner):
        fp = fingerprint(f)
        aid = f.get("asset_id")
        if aid not in plans:
            try:
                plans[aid] = plan_for(d, aid)
            except ValueError:
                plans[aid] = {}
        due = (plans[aid].get("due") or {}).get("date")
        risk_id = str(uuid.uuid5(NAMESPACE, f"risk:{fp}"))
        risk = {"uuid": risk_id, "title": f"{f.get('asset_name')}: {f.get('title')}",
                "description": f.get("detail") or f.get("title"), "statement": f.get("remediation") or "",
                "status": "open",
                "props": [{"name": "severity", "ns": "https://keycensus.dev/ns", "value": f.get("severity")},
                          {"name": "fingerprint", "ns": "https://keycensus.dev/ns", "value": fp},
                          {"name": "rule", "ns": "https://keycensus.dev/ns", "value": f.get("rule_id")},
                          {"name": "fix-owner", "ns": "https://keycensus.dev/ns", "value": f.get("fix_owner") or "you"},
                          *({"name": "control", "ns": "https://keycensus.dev/ns", "value": c}
                            for c in f.get("controls") or [])]}  # fmt: skip
        if due:
            risk["deadline"] = f"{due}T23:59:59Z"
        risks.append(risk)
        items.append({"uuid": str(uuid.uuid5(NAMESPACE, f"item:{fp}")), "title": risk["title"],
                      "description": f"keycensus finding {f.get('rule_id')} on {aid}.",
                      "related-risks": [{"risk-uuid": risk_id}]})  # fmt: skip
    return {"plan-of-action-and-milestones": {
        "uuid": str(uuid.uuid5(NAMESPACE, f"poam:{scanned}:{len(items)}")),
        "metadata": {"title": "keycensus plan of action and milestones",
                     "last-modified": scanned or "1970-01-01T00:00:00Z", "version": __version__,
                     "oscal-version": "1.1.2",
                     "remarks": f"From the keycensus scan of {scanned[:10]}, policy {d.get('policy')}, status "
                                f"{(d.get('summary') or {}).get('scan_status')}."},
        "poam-items": items,
        "risks": risks,
    }}  # fmt: skip


def dumps_oscal(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2) + "\n"
