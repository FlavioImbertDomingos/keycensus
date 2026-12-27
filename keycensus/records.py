"""People's decisions about the inventory: owners, due dates, retirements, risk exceptions, annual reviews.

    ui:
      state: /var/lib/keycensus/records.db
      roles:
        viewer: [group:everyone]
        owner: [group:app-owners]
        crypto_team: [group:crypto-team]
        approver: [group:security-leads, email:ciso@example.com]
      exceptions:
        max_days: 365
        two_approvers_for: [critical, high]

Rules (docs/WEB-UI.md): these records change keycensus's own data and never a key store; every change needs
a signed-in person; nobody approves their own request, and critical and high findings need two different
approvers; an exception always expires; every change is an event, and the state is rebuilt from the events.
Every permission check is in this module, on the server: a page hiding a button is never the check.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from .model import iso, utcnow

log = logging.getLogger(__name__)

ROLES = ("viewer", "owner", "crypto_team", "approver")
MAX_TEXT = 2000
_SEVERITIES = ("critical", "high", "medium", "low", "info")


class RecordError(Exception):
    """A change the person may not make, or that does not make sense. Shown to them as is."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class Forbidden(RecordError):
    def __init__(self, message: str):
        super().__init__(message, 403)


@dataclass(frozen=True)
class Actor:
    """A signed-in person: identity (from the OIDC claims), e-mail, groups, and the roles they map to."""

    identity: str
    email: str | None = None
    groups: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()
    signed_in: bool = True  # False for an API token: it may read, never change anything

    def names(self) -> set[str]:
        """Every way an owner field can name this person: their identity, e-mail and groups."""
        out = {self.identity.lower()}
        if self.email:
            out.add(self.email.lower())
        out |= {g.lower() for g in self.groups} | {f"group:{g}".lower() for g in self.groups}
        return out


@dataclass
class UiSettings:
    state: Path
    roles: dict[str, list[str]]
    max_days: int = 365
    two_approvers_for: tuple[str, ...] = ("critical", "high")

    @classmethod
    def from_config(cls, block: dict[str, Any] | None, base_dir: str | None = None) -> UiSettings | None:
        if not block:
            return None
        roles = block.get("roles") or {}
        unknown = sorted(set(roles) - set(ROLES))
        if unknown:
            raise RecordError(f"ui.roles: unknown role(s) {', '.join(unknown)}; the roles are {', '.join(ROLES)}")
        for role, members in roles.items():
            if not isinstance(members, list) or not all(isinstance(m, str) and ":" in m for m in members):
                raise RecordError(f"ui.roles.{role}: a list of group:NAME, email:ADDRESS or subject:ID entries")
        ex = block.get("exceptions") or {}
        max_days = int(ex.get("max_days", 365))
        if not 1 <= max_days <= 3650:
            raise RecordError("ui.exceptions.max_days: between 1 and 3650")
        two = tuple(str(s) for s in ex.get("two_approvers_for", ["critical", "high"]))
        if set(two) - set(_SEVERITIES):
            raise RecordError(f"ui.exceptions.two_approvers_for: severities from {', '.join(_SEVERITIES)}")
        state = Path(str(block.get("state", "keycensus-records.db")))
        if not state.is_absolute() and base_dir:
            state = Path(base_dir) / state
        return cls(state=state, roles={r: list(m) for r, m in roles.items()}, max_days=max_days,
                   two_approvers_for=two)  # fmt: skip

    def actor(self, identity: str, email: str | None, groups, subject: str | None = None,
              signed_in: bool = True) -> Actor:  # fmt: skip
        groups = frozenset(str(g) for g in (groups or []))
        mine = {f"group:{g}" for g in groups}
        if email:
            mine.add(f"email:{email.lower()}")
        if subject:
            mine.add(f"subject:{subject}")

        def entry(m: str) -> str:  # e-mail addresses compare without case; groups and subjects exactly
            kind, _, value = m.strip().partition(":")
            return f"email:{value.lower()}" if kind.lower() == "email" else f"{kind.lower()}:{value}"

        roles = {r for r, members in self.roles.items() if mine & {entry(m) for m in members}}
        if not signed_in:  # an API token: it may read the pages, never change anything
            roles = {"viewer"}
        return Actor(identity=identity, email=email, groups=groups, roles=frozenset(roles), signed_in=signed_in)


# ---------------------------------------------------------------- the state, rebuilt from events
@dataclass
class State:
    owners: dict[str, dict] = field(default_factory=dict)  # asset id -> {owner, by, at, note}
    due: dict[str, dict] = field(default_factory=dict)  # finding fingerprint -> {date, by, at, reason}
    retirements: dict[str, dict] = field(default_factory=dict)  # asset id -> {reason, by, at, ticket}
    exceptions: dict[str, dict] = field(default_factory=dict)  # id -> the request, approvals and outcome
    reviews: list[dict] = field(default_factory=list)

    def exception_status(self, ex: dict, now: datetime | None = None) -> str:
        """requested, approved, rejected, revoked or expired."""
        if ex.get("revoked"):
            return "revoked"
        if ex.get("rejected"):
            return "rejected"
        if datetime.fromisoformat(ex["expires"]) <= (now or utcnow()):
            return "expired"
        return "approved" if len(ex["approvals"]) >= ex["approvals_needed"] else "requested"

    def active_exception(self, fingerprint: str, now: datetime | None = None) -> dict | None:
        for ex in self.exceptions.values():
            if ex["fingerprint"] == fingerprint and self.exception_status(ex, now) == "approved":
                return ex
        return None


def rebuild(events: list[dict]) -> State:
    s = State()
    for e in events:
        k, d, who, at = e["kind"], e["data"], e["actor"], e["ts"]
        if k == "owner.set":
            s.owners[e["target"]] = {"owner": d["owner"], "by": who, "at": at, "note": d.get("note")}
        elif k == "due.set":
            s.due[e["target"]] = {"date": d["date"], "by": who, "at": at, "reason": d.get("reason")}
        elif k == "retire.decided":
            s.retirements[e["target"]] = {"reason": d["reason"], "by": who, "at": at, "ticket": d.get("ticket")}
        elif k == "exception.requested":
            s.exceptions[e["target"]] = {"id": e["target"], **d, "requested_by": who, "requested_at": at,
                                         "approvals": [], "rejected": None, "revoked": None}  # fmt: skip
        elif k == "exception.approved":
            s.exceptions[e["target"]]["approvals"].append({"by": who, "at": at, "note": d.get("note")})
        elif k == "exception.rejected":
            s.exceptions[e["target"]]["rejected"] = {"by": who, "at": at, "reason": d["reason"]}
        elif k == "exception.revoked":
            s.exceptions[e["target"]]["revoked"] = {"by": who, "at": at, "reason": d["reason"]}
        elif k == "review.signed":
            s.reviews.append({**d, "by": who, "at": at})
        elif k == "exception.expired":
            s.exceptions[e["target"]]["expired_logged"] = at
    return s


# ---------------------------------------------------------------- the store
class Records:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
      target TEXT NOT NULL, data TEXT NOT NULL);
    """

    def __init__(self, settings: UiSettings, audit=None):
        self.settings, self.audit = settings, audit
        settings.state.parent.mkdir(parents=True, exist_ok=True)
        new = not settings.state.exists()
        self.db = sqlite3.connect(settings.state, check_same_thread=False, isolation_level=None)
        if new:
            settings.state.chmod(0o600)
        self.db.executescript(self.SCHEMA)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.lock = threading.Lock()
        self.on_change = None  # serve sets this to rebuild the exports
        self.apps: dict[str, str | None] = {}  # application -> owner, from the latest inventory

    def events(self, target: str | None = None) -> list[dict]:
        sql, args = "SELECT id, ts, actor, kind, target, data FROM events", ()
        if target is not None:
            sql, args = sql + " WHERE target=?", (target,)
        return [{"id": r[0], "ts": r[1], "actor": r[2], "kind": r[3], "target": r[4], "data": json.loads(r[5])}
                for r in self.db.execute(sql + " ORDER BY id", args)]  # fmt: skip

    def state(self) -> State:
        return rebuild(self.events())

    def _add(self, actor: Actor, kind: str, target: str, data: dict) -> dict:
        ts = iso(utcnow())
        with self.lock:
            self.db.execute("INSERT INTO events(ts, actor, kind, target, data) VALUES (?,?,?,?,?)",
                            (ts, actor.identity, kind, target, json.dumps(data, sort_keys=True)))  # fmt: skip
        if self.audit:
            self.audit.write(f"record.{kind}", identity=actor.identity, target=target, record=data)
        if self.on_change:
            self.on_change()
        return {"ts": ts, "actor": actor.identity, "kind": kind, "target": target, "data": data}

    # ---- checks ----------------------------------------------------------
    @staticmethod
    def _need(actor: Actor, *roles: str) -> None:
        if not actor.signed_in:
            raise Forbidden("sign in to make changes: API tokens can only read")
        if not actor.roles & set(roles):
            raise Forbidden(f"needs the {' or '.join(r.replace('_', ' ') for r in roles)} role")

    @staticmethod
    def _text(value: str | None, what: str, required: bool = True) -> str:
        value = (value or "").strip()
        if required and not value:
            raise RecordError(f"{what} is required")
        if len(value) > MAX_TEXT:
            raise RecordError(f"{what}: at most {MAX_TEXT} characters")
        return value

    def owns(self, actor: Actor, asset: dict, state: State | None = None) -> bool:
        return bool(actor.names() & {o.lower() for o in owners_of(asset, state or self.state(), self.apps)})

    def _may_act_on(self, actor: Actor, asset: dict, state: State) -> None:
        self._need(actor, "owner", "crypto_team")
        if "crypto_team" not in actor.roles and not self.owns(actor, asset, state):
            raise Forbidden("you can act only on assets you own")

    # ---- actions ---------------------------------------------------------
    def claim(self, actor: Actor, asset: dict) -> dict:
        self._need(actor, "owner", "crypto_team")
        state = self.state()
        if owners_of(asset, state, self.apps):
            raise RecordError("this asset already has an owner")
        return self._add(actor, "owner.set", asset["id"], {"owner": actor.email or actor.identity, "note": "claimed"})

    def assign_owner(self, actor: Actor, asset: dict, owner: str, note: str | None = None) -> dict:
        self._need(actor, "crypto_team")
        owner = self._text(owner, "owner")
        if len(owner) > 200 or not re.match(r"^[\w.@:+-][\w .@:+-]*$", owner):
            raise RecordError("owner: an e-mail address, a user or group:NAME")
        return self._add(actor, "owner.set", asset["id"], {"owner": owner, "note": self._text(note, "note", False)})

    def set_due(self, actor: Actor, finding: dict, asset: dict, when: str, reason: str) -> dict:
        state = self.state()
        self._may_act_on(actor, asset, state)
        try:
            day = date.fromisoformat(when)
        except ValueError as exc:
            raise RecordError("due date: YYYY-MM-DD") from exc
        if day < utcnow().date():
            raise RecordError("a due date cannot be in the past")
        return self._add(actor, "due.set", finding["fingerprint"],
                         {"date": day.isoformat(), "reason": self._text(reason, "reason"),
                          "rule_id": finding["rule_id"], "asset_id": finding["asset_id"]})  # fmt: skip

    def retire(self, actor: Actor, asset: dict, reason: str, ticketer=None) -> dict:
        state = self.state()
        self._may_act_on(actor, asset, state)
        if asset["id"] in state.retirements:
            raise RecordError("retirement is already decided for this asset")
        reason = self._text(reason, "reason")
        ticket = None
        if ticketer is not None:
            ticket = ticketer(asset, reason, owners_of(asset, state, self.apps), actor)
        return self._add(actor, "retire.decided", asset["id"], {"reason": reason, "ticket": ticket,
                                                                 "asset_name": asset.get("name")})  # fmt: skip

    def request_exception(self, actor: Actor, finding: dict, asset: dict, reason: str, controls: str,
                          expires: str) -> dict:  # fmt: skip
        state = self.state()
        self._may_act_on(actor, asset, state)
        fp = finding["fingerprint"]
        for ex in state.exceptions.values():
            if ex["fingerprint"] == fp and state.exception_status(ex) in ("requested", "approved"):
                raise RecordError(f"{ex['id']} already covers this finding")
        try:
            day = date.fromisoformat(expires)
        except ValueError as exc:
            raise RecordError("expires: YYYY-MM-DD") from exc
        today = utcnow().date()
        if day <= today:
            raise RecordError("an exception must expire in the future")
        if (day - today).days > self.settings.max_days:
            raise RecordError(f"an exception can last at most {self.settings.max_days} days")
        sev = str(finding.get("severity"))
        needed = 2 if sev in self.settings.two_approvers_for else 1
        ex_id = f"EX-{len(state.exceptions) + 1:04d}"
        expires_at = datetime.combine(day, datetime.min.time(), tzinfo=utcnow().tzinfo)
        return self._add(actor, "exception.requested", ex_id, {
            "fingerprint": fp, "rule_id": finding["rule_id"], "asset_id": finding["asset_id"],
            "asset_name": finding.get("asset_name"), "severity": sev, "reason": self._text(reason, "reason"),
            "compensating_controls": self._text(controls, "compensating controls"), "expires": iso(expires_at),
            "approvals_needed": needed,
        })  # fmt: skip

    def _exception(self, ex_id: str) -> tuple[State, dict]:
        state = self.state()
        ex = state.exceptions.get(ex_id)
        if ex is None:
            raise RecordError(f"no exception {ex_id}", 404)
        return state, ex

    def approve(self, actor: Actor, ex_id: str, note: str | None = None) -> dict:
        self._need(actor, "approver")
        state, ex = self._exception(ex_id)
        status = state.exception_status(ex)
        if status != "requested":
            raise RecordError(f"{ex_id} is {status}")
        if actor.identity == ex["requested_by"]:
            raise Forbidden("you cannot approve an exception you requested")
        if actor.identity in {a["by"] for a in ex["approvals"]}:
            raise Forbidden("you have already approved this exception; it needs a different approver")
        return self._add(actor, "exception.approved", ex_id, {"note": self._text(note, "note", False)})

    def reject(self, actor: Actor, ex_id: str, reason: str) -> dict:
        self._need(actor, "approver")
        state, ex = self._exception(ex_id)
        if state.exception_status(ex) != "requested":
            raise RecordError(f"{ex_id} is {state.exception_status(ex)}")
        if actor.identity == ex["requested_by"]:
            raise Forbidden("you cannot decide on an exception you requested")
        return self._add(actor, "exception.rejected", ex_id, {"reason": self._text(reason, "reason")})

    def revoke(self, actor: Actor, ex_id: str, reason: str) -> dict:
        self._need(actor, "crypto_team", "approver")
        state, ex = self._exception(ex_id)
        if state.exception_status(ex) not in ("requested", "approved"):
            raise RecordError(f"{ex_id} is {state.exception_status(ex)}")
        return self._add(actor, "exception.revoked", ex_id, {"reason": self._text(reason, "reason")})

    def sign_review(self, actor: Actor, scope: str, summary: str, numbers: dict) -> dict:
        self._need(actor, "approver")
        n = len(self.state().reviews) + 1
        return self._add(actor, "review.signed", f"REVIEW-{n:03d}", {"scope": self._text(scope, "scope"),
                                                                       "summary": self._text(summary, "summary"),
                                                                       "numbers": numbers})  # fmt: skip

    def log_expiries(self, now: datetime | None = None) -> list[str]:
        """Write `exception.expired` once for each exception that has run out, so the log shows when it ended."""
        state = self.state()
        done = []
        system = Actor(identity="keycensus", roles=frozenset(), signed_in=True)
        for ex in state.exceptions.values():
            if state.exception_status(ex, now) == "expired" and not ex.get("expired_logged"):
                self._add(system, "exception.expired", ex["id"], {"fingerprint": ex["fingerprint"],
                                                                   "expires": ex["expires"]})  # fmt: skip
                done.append(ex["id"])
        return done

    def export(self) -> dict:
        s = self.state()
        return {"generated_at": iso(utcnow()), "events": self.events(), "owners": s.owners, "due": s.due,
                "retirements": s.retirements,
                "exceptions": [{**ex, "status": s.exception_status(ex)} for ex in s.exceptions.values()],
                "reviews": s.reviews}  # fmt: skip


def owners_of(asset: dict, state: State, apps: dict[str, str | None] | None = None) -> list[str]:
    """Who owns an asset: the UI's record first, then its applications' owners and CODEOWNERS, as triage reads
    them. `apps` is {application name: owner} from the inventory."""
    out = []
    rec = state.owners.get(asset["id"])
    if rec:
        out.append(rec["owner"])
    for name in asset.get("applications") or []:
        owner = (apps or {}).get(name)
        if owner and owner not in out:
            out.append(owner)
    out += [o for o in ((asset.get("extra") or {}).get("codeowners") or []) if o not in out]
    return out


def apply(inv, records: Records, now: datetime | None = None) -> None:
    """Put the records on the inventory before it is exported: owners on assets, and each finding's status
    (open, overdue, accepted), its due date and the exception that accepts it. Nothing is removed."""
    from .tickets import fingerprint  # noqa: PLC0415
    from .triage import _due  # noqa: PLC0415

    now = now or utcnow()
    records.log_expiries(now)
    state = records.state()
    d = inv.to_dict()
    by_asset: dict[str, list[dict]] = {}
    for f in d.get("findings") or []:
        by_asset.setdefault(f["asset_id"], []).append(f)
    assets = {a["id"]: a for a in d.get("assets") or []}
    for a in inv.assets:
        rec = state.owners.get(a.id)
        if rec:
            a.extra = {**a.extra, "owner": rec["owner"], "owner_from": "keycensus UI"}
        if a.id in state.retirements:
            a.extra = {**a.extra, "retirement": state.retirements[a.id]}
    due_cache: dict[str, str] = {}
    today = now.date().isoformat()
    for f in inv.findings:
        fp = fingerprint({"rule_id": f.rule_id, "asset_id": f.asset_id})
        ex = state.active_exception(fp, now)
        if fp in state.due:
            due = state.due[fp]["date"]
        else:
            if f.asset_id not in due_cache:
                a = assets.get(f.asset_id) or {}
                due_cache[f.asset_id] = _due(d, a, by_asset.get(f.asset_id, []))["date"] if a else ""
            due = due_cache[f.asset_id]
        f.due = due or None
        if ex:
            f.status = "accepted"
            f.exception = {"id": ex["id"], "reason": ex["reason"], "expires": ex["expires"],
                           "approved_by": [x["by"] for x in ex["approvals"]],
                           "requested_by": ex["requested_by"]}  # fmt: skip
        else:
            f.status = "overdue" if due and due < today else "open"
            f.exception = None


def expiring(state: State, days: int = 30, now: datetime | None = None) -> list[dict]:
    now = now or utcnow()
    soon = now + timedelta(days=days)
    return [
        ex for ex in state.exceptions.values()
        if state.exception_status(ex, now) == "approved" and datetime.fromisoformat(ex["expires"]) <= soon
    ]  # fmt: skip
