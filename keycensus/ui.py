"""The web UI: pages over the inventory, and the forms where people record decisions (docs/WEB-UI.md).

Served by `keycensus serve` and `keycensus server run` under /ui/ when the config has a `ui:` block. Pages are
rendered here, with Jinja2 autoescaping on: every value that came from a scan (a certificate subject, a key
label) is text, never markup. No JavaScript, nothing from another origin (see CSP). Every change is a POST
that needs an OIDC session and its CSRF token; the role checks are in keycensus.records.
"""

from __future__ import annotations

import hmac
import logging
from collections import Counter
from datetime import timedelta
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from jinja2 import Environment, PackageLoader, select_autoescape

from .model import utcnow
from .records import Actor, Forbidden, RecordError, Records, State, UiSettings, expiring, owners_of
from .tickets import fingerprint

log = logging.getLogger(__name__)

CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")  # fmt: skip
HEADERS = {"Content-Security-Policy": CSP, "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
           "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}  # fmt: skip
PAGE_SIZE = 200


_env = Environment(loader=PackageLoader("keycensus", "templates"),
                   autoescape=select_autoescape(default=True, default_for_string=True))  # fmt: skip
CSS = (files("keycensus") / "templates" / "ui_style.css").read_text(encoding="utf-8")


class Ui:
    def __init__(self, settings: UiSettings, records: Records, state, tickets_cfg: dict | None = None,
                 agent_store=None):  # fmt: skip
        self.settings, self.records, self.state = settings, records, state
        self.tickets_cfg, self.agent_store = tickets_cfg, agent_store

    # ---- the inventory, as the pages need it ------------------------------
    def _inv(self) -> dict:
        with self.state.lock:
            return getattr(self.state, "current", None) or {}

    def _nav(self) -> list[tuple[str, str]]:
        nav = [("/ui/", "Overview"), ("/ui/findings", "Findings"), ("/ui/unclaimed", "Unclaimed"),
               ("/ui/exceptions", "Exceptions"), ("/ui/review", "Annual review")]  # fmt: skip
        if self.agent_store is not None:
            nav.append(("/ui/agents", "Agents"))
        return nav + [("/report.html", "Report")]

    def _render(self, name: str, actor: Actor, here: str, **ctx) -> bytes:
        return _env.get_template(f"ui_{name}.html").render(nav=self._nav(), here=here, actor=actor, **ctx).encode()

    def _findings(self, d: dict, rs: State) -> list[dict]:
        """Every finding with its live status from the records, its owners and a link to its asset."""
        now = utcnow()
        today = now.date().isoformat()
        assets = {a["id"]: a for a in d.get("assets") or []}
        apps = {x.get("name"): x.get("owner") for x in d.get("applications") or []}
        self.records.apps = apps
        pending = {ex["fingerprint"]: ex["id"] for ex in rs.exceptions.values()
                   if rs.exception_status(ex, now) == "requested"}  # fmt: skip
        out = []
        for f in d.get("findings") or []:
            fp = fingerprint(f)
            a = assets.get(f["asset_id"]) or {"id": f["asset_id"]}
            ex = rs.active_exception(fp, now)
            due = rs.due[fp]["date"] if fp in rs.due else f.get("due")
            status = "accepted" if ex else ("overdue" if due and due < today else "open")
            out.append({**f, "fingerprint": fp, "status": status, "due": due, "pending": pending.get(fp),
                        "exception": ex and {"id": ex["id"], "reason": ex["reason"], "expires": ex["expires"]},
                        "owners": owners_of(a, rs, apps), "zone": (a.get("extra") or {}).get("zone"),
                        "link": urlencode({"id": f["asset_id"]})})  # fmt: skip
        return out

    # ---- pages -------------------------------------------------------------
    def get(self, path: str, query: str, actor: Actor, csrf: str | None, msg: str = "") -> tuple[int, str, bytes]:
        if path == "/ui/style.css":
            return 200, "text/css; charset=utf-8", CSS.encode()
        if "viewer" not in actor.roles and not actor.roles:
            return 403, "text/plain; charset=utf-8", b"your account has no role in ui.roles\n"
        q = {k: v[0][:200] for k, v in parse_qs(query).items()}
        msg = q.get("done", "")
        d = self._inv()
        if not d:
            return 503, "text/plain; charset=utf-8", b"first scan not finished yet\n"
        rs = self.records.state()
        common = {"csrf": csrf, "msg": msg, "error": q.get("error", "")}
        rows = self._findings(d, rs)
        if path in ("/ui", "/ui/"):
            counts = Counter(r["status"] for r in rows)
            unclaimed = sum(1 for a in d.get("assets") or [] if not owners_of(a, rs, self.records.apps))
            last = rs.reviews[-1] if rs.reviews else None
            nxt = None
            if last:
                from datetime import date  # noqa: PLC0415

                nxt = (date.fromisoformat(last["at"][:10]) + timedelta(days=365)).isoformat()
            quantum = len({r["asset_id"] for r in rows if r["rule_id"] == "quantum-vulnerable"})
            return 200, "text/html; charset=utf-8", self._render(
                "overview", actor, "/ui/", title="Overview", generated_at=d.get("generated_at", "")[:19],
                n_assets=len(d.get("assets") or []), counts=counts, unclaimed=unclaimed, quantum=quantum,
                pending=sum(1 for ex in rs.exceptions.values() if rs.exception_status(ex) == "requested"),
                soon=len(expiring(rs)), last_review=last, next_review=nxt, **common)  # fmt: skip
        if path == "/ui/findings":
            sel = [r for r in rows if (not q.get("status") or r["status"] == q["status"])
                   and (not q.get("severity") or r["severity"] == q["severity"])
                   and (not q.get("q") or q["q"].lower() in " ".join(str(r.get(k) or "") for k in
                        ("rule_id", "asset_name", "source", "zone", "title")).lower())]  # fmt: skip
            order = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
            sel.sort(key=lambda r: ({"overdue": 0, "open": 1, "accepted": 2}[r["status"]], order.get(r["severity"], 9)))
            return 200, "text/html; charset=utf-8", self._render(
                "findings", actor, "/ui/findings", title="Findings", rows=sel[:PAGE_SIZE], total=len(sel),
                q={k: q.get(k, "") for k in ("status", "severity", "q")},
                severities=["critical", "high", "medium", "low", "info"], **common)  # fmt: skip
        if path == "/ui/asset":
            a = next((x for x in d.get("assets") or [] if x["id"] == q.get("id")), None)
            if a is None:
                return 404, "text/plain; charset=utf-8", b"no such asset in the latest scan\n"
            fs = [r for r in rows if r["asset_id"] == a["id"]]
            owners = owners_of(a, rs, self.records.apps)
            act = bool(actor.signed_in and ("crypto_team" in actor.roles or
                                            ("owner" in actor.roles and self.records.owns(actor, a, rs))))  # fmt: skip
            can = {"claim": actor.signed_in and not owners and bool(actor.roles & {"owner", "crypto_team"}),
                   "assign": actor.signed_in and "crypto_team" in actor.roles, "retire": act, "act": act}  # fmt: skip
            targets = {a["id"], *(r["fingerprint"] for r in fs)}
            targets |= {ex["id"] for ex in rs.exceptions.values() if ex["asset_id"] == a["id"]}
            history = [{**e, "summary": _summary(e)} for e in self.records.events() if e["target"] in targets]
            return 200, "text/html; charset=utf-8", self._render(
                "asset", actor, "/ui/findings", title=a.get("name") or a["id"], a=a, findings=fs, owners=owners,
                retirement=rs.retirements.get(a["id"]), can=can, history=history,
                two=self.settings.two_approvers_for, max_days=self.settings.max_days, **common)  # fmt: skip
        if path == "/ui/unclaimed":
            worst = {}
            sev = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
            for r in rows:
                cur = worst.get(r["asset_id"])
                if cur is None or sev.get(r["severity"], 9) < sev.get(cur, 9):
                    worst[r["asset_id"]] = r["severity"]
            un = [{"name": a.get("name"), "kind": a.get("kind"), "source": a.get("source"), "worst": worst.get(a["id"]),
                   "ask": [u.get("id") for u in a.get("used_by") or []][:5], "link": urlencode({"id": a["id"]})}
                  for a in d.get("assets") or [] if not owners_of(a, rs, self.records.apps)]  # fmt: skip
            un.sort(key=lambda r: sev.get(r["worst"] or "", 9))
            return (
                200,
                "text/html; charset=utf-8",
                self._render(
                    "unclaimed", actor, "/ui/unclaimed", title="Unclaimed", rows=un[:PAGE_SIZE], total=len(un), **common
                ),
            )
        if path == "/ui/exceptions":
            now = utcnow()
            items = [{**ex, "status": rs.exception_status(ex, now), "approvers": [x["by"] for x in ex["approvals"]],
                      "link": urlencode({"id": ex["asset_id"]})} for ex in rs.exceptions.values()]  # fmt: skip
            groups = [(title, [x for x in items if x["status"] == s]) for title, s in
                      (("Waiting for approval", "requested"), ("Approved", "approved"), ("Expired", "expired"),
                       ("Rejected", "rejected"), ("Revoked", "revoked"))]  # fmt: skip
            return 200, "text/html; charset=utf-8", self._render(
                "exceptions", actor, "/ui/exceptions", title="Exceptions", groups=[g for g in groups if g[1]],
                can_approve=actor.signed_in and "approver" in actor.roles,
                can_revoke=actor.signed_in and bool(actor.roles & {"approver", "crypto_team"}), **common)  # fmt: skip
        if path == "/ui/review":
            return 200, "text/html; charset=utf-8", self._render(
                "review", actor, "/ui/review", title="Annual review", numbers=self.numbers(d, rows), reviews=rs.reviews,
                can_sign=actor.signed_in and "approver" in actor.roles, **common)  # fmt: skip
        if path == "/ui/agents" and self.agent_store is not None:
            return (
                200,
                "text/html; charset=utf-8",
                self._render("agents", actor, "/ui/agents", title="Agents", rows=self.agent_store.agents(), **common),
            )
        return 404, "text/plain; charset=utf-8", b"not found\n"

    @staticmethod
    def numbers(d: dict, rows: list[dict]) -> dict[str, Any]:
        st = Counter(r["status"] for r in rows)
        assets = d.get("assets") or []
        return {"assets": len(assets),
                "quantum_vulnerable_assets": len({r["asset_id"] for r in rows if r["rule_id"] == "quantum-vulnerable"}),
                "protocols": sum(1 for a in assets if a.get("kind") == "protocol"),
                "open_findings": st["open"], "overdue_findings": st["overdue"], "accepted_findings": st["accepted"],
                "sources": len(d.get("sources") or [])}  # fmt: skip

    # ---- changes -----------------------------------------------------------
    def post(self, form: dict[str, str], actor: Actor) -> tuple[int, str]:
        """(status, where to go next or the error). The CSRF and session checks happen before this."""
        d = self._inv()
        rs = self.records.state()
        rows = {r["fingerprint"]: r for r in self._findings(d, rs)} if d else {}
        assets = {a["id"]: a for a in d.get("assets") or []}
        action = form.get("action", "")
        back = "/ui/"
        try:
            if action in ("claim", "assign", "retire"):
                a = assets.get(form.get("asset", ""))
                if a is None:
                    raise RecordError("no such asset in the latest scan", 404)
                back = "/ui/asset?" + urlencode({"id": a["id"]})
                if action == "claim":
                    self.records.claim(actor, a)
                    done = "claimed"
                elif action == "assign":
                    self.records.assign_owner(actor, a, form.get("owner", ""), form.get("note"))
                    done = "owner assigned"
                else:
                    self.records.retire(actor, a, form.get("reason", ""), self._ticketer())
                    done = "retirement decided"
            elif action in ("due", "request"):
                f = rows.get(form.get("fingerprint", ""))
                if f is None:
                    raise RecordError("no such finding in the latest scan", 404)
                a = assets.get(f["asset_id"]) or {"id": f["asset_id"]}
                back = "/ui/asset?" + urlencode({"id": a["id"]})
                if action == "due":
                    self.records.set_due(actor, f, a, form.get("date", ""), form.get("reason", ""))
                    done = "due date set"
                else:
                    self.records.request_exception(actor, f, a, form.get("reason", ""), form.get("controls", ""),
                                                   form.get("expires", ""))  # fmt: skip
                    done = "exception requested"
            elif action in ("approve", "reject", "revoke"):
                back = "/ui/exceptions"
                ex_id = form.get("id", "")
                if action == "approve":
                    self.records.approve(actor, ex_id, form.get("note"))
                elif action == "reject":
                    self.records.reject(actor, ex_id, form.get("reason", ""))
                else:
                    self.records.revoke(actor, ex_id, form.get("reason", ""))
                done = f"{ex_id} {action}d" if action != "approve" else f"{ex_id} approved"
            elif action == "review":
                back = "/ui/review"
                self.records.sign_review(actor, form.get("scope", ""), form.get("summary", ""),
                                         self.numbers(d, list(rows.values())))  # fmt: skip
                done = "review signed off"
            else:
                raise RecordError("unknown action")
        except RecordError as exc:
            sep = "&" if "?" in back else "?"
            return exc.status, f"{back}{sep}{urlencode({'error': str(exc)})}"
        sep = "&" if "?" in back else "?"
        return 303, f"{back}{sep}{urlencode({'done': done})}"

    def _ticketer(self):
        """Opens the retirement ticket through `tickets:` (docs/TICKETS.md), or None when none is configured."""
        if not self.tickets_cfg:
            return None
        cfg = self.tickets_cfg

        def open_ticket(asset: dict, reason: str, owners: list[str], actor: Actor) -> str:
            from .tickets import TicketError, client  # noqa: PLC0415

            title = f"Retire {asset.get('name') or asset['id']} ({asset.get('algorithm') or asset.get('kind')})"
            body = (f"{actor.identity} decided in keycensus that this key should be retired.\n\nReason: {reason}\n\n"
                    f"Asset: {asset.get('name')}\nSource: {asset.get('source')}\nLocation: {asset.get('location')}\n"
                    f"Owner: {', '.join(owners) or 'unknown'}\n\nkeycensus does not retire it. The owner does, "
                    f"and the record closes once a scan no longer finds it.")  # fmt: skip
            try:
                return client(cfg).create({"rule_id": "retire", "asset_id": asset["id"], "severity": "medium"},
                                          title, body)  # fmt: skip
            except TicketError as exc:
                raise RecordError(f"the ticket could not be opened, so nothing was recorded: {exc}", 502) from exc

        return open_ticket


def _summary(e: dict) -> str:
    d = e["data"]
    k = e["kind"]
    if k == "owner.set":
        return f"owner {d['owner']}"
    if k == "due.set":
        return f"due {d['date']} for {d.get('rule_id')}: {d.get('reason')}"
    if k == "retire.decided":
        return f"{d['reason']}" + (f" (ticket {d['ticket']})" if d.get("ticket") else "")
    if k.startswith("exception."):
        return f"{e['target']} {d.get('reason') or d.get('note') or ''}".strip()
    return ""


def origin_ok(headers, host: str | None) -> bool:
    """A POST must come from a page of this server. A missing Origin (older clients) is left to the CSRF token;
    a foreign or "null" one is refused."""
    origin = headers.get("Origin")
    if origin is None:
        ref = headers.get("Referer")
        return ref is None or urlparse(ref).netloc == host
    return origin != "null" and urlparse(origin).netloc == host


def csrf_ok(expected: str | None, given: str | None) -> bool:
    return bool(expected and given and hmac.compare_digest(expected, given))


__all__ = ["Ui", "csrf_ok", "origin_ok", "Forbidden"]
