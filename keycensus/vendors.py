"""The suppliers only they can answer for: what you asked, when, who chases it, and the date it stops being a wait.

vendors.yml is a file you keep. keycensus reads it and never writes it, and it sends nothing to a vendor. Each entry
has two dates: the day the contract notice is due, and the day a replacement would have to start to be ready in time.
The earlier one is the deadline. A vendor that has not answered counts as unknown, never as fine.
"""

from __future__ import annotations

import calendar
import fnmatch
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .analysis import strength, transitions
from .model import CryptoAsset

ESCALATE_AFTER, PLAN_AFTER = 30, 60  # days without an answer
REPLACE_MONTHS = 12
FIELDS = {"name", "owner", "covers", "devices", "asked", "answered", "can_change", "committed", "notice", "need_by",
          "replace_months", "note"}  # fmt: skip
DATES = ("asked", "answered", "committed", "notice", "need_by")

NOT_ASKED, WAITING, ESCALATE, SILENT = "not-asked", "waiting", "escalate", "silent"
ON_TRACK, NO_DATE, LATE, CANNOT = "on-track", "no-date", "late", "cannot"
# No answer that says what the product can do: its devices are in the "we don't know yet" number.
UNKNOWN = (NOT_ASKED, WAITING, ESCALATE, SILENT)
LABEL = {
    NOT_ASKED: "Not asked",
    WAITING: "Waiting",
    ESCALATE: "No answer yet",
    SILENT: "No answer: unknown",
    ON_TRACK: "On track",
    NO_DATE: "No date given",
    LATE: "Too late",
    CANNOT: "Cannot change",
}


class VendorError(ValueError):
    pass


@dataclass
class Vendor:
    name: str
    owner: str | None = None
    covers: list[str] = field(default_factory=list)
    devices: int | None = None
    asked: date | None = None
    answered: date | None = None
    can_change: bool | None = None
    committed: date | None = None
    notice: date | None = None
    need_by: date | None = None
    replace_months: int = REPLACE_MONTHS
    note: str | None = None


@dataclass
class Vendors:
    vendors: list[Vendor]
    escalate_after: int = ESCALATE_AFTER
    plan_after: int = PLAN_AFTER


def months_before(day: date, months: int) -> date:
    y, m = divmod(day.year * 12 + day.month - 1 - months, 12)
    return date(y, m + 1, min(day.day, calendar.monthrange(y, m + 1)[1]))


def _whole(value: Any, what: str, low: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < low:
        raise VendorError(f"{what}: expected a whole number of {low} or more, got {value!r}")
    return value


def _vendor(raw: Any, n: int) -> Vendor:
    if not isinstance(raw, dict) or not str(raw.get("name") or "").strip():
        raise VendorError(f"vendor {n}: needs a name")
    who = f"vendor {raw['name']!r}"
    if extra := set(raw) - FIELDS:
        raise VendorError(f"{who}: unknown field(s) {', '.join(sorted(map(str, extra)))}; "
                          f"expected {', '.join(sorted(FIELDS))}")  # fmt: skip
    kw: dict[str, Any] = {"name": str(raw["name"]).strip()}
    for key in DATES:
        value = raw.get(key)
        if value is not None and (isinstance(value, datetime) or not isinstance(value, date)):
            raise VendorError(f"{who}: {key} must be a date such as 2027-03-31, got {value!r}")
        kw[key] = value
    covers = raw.get("covers") or []
    kw["covers"] = [str(c) for c in (covers if isinstance(covers, list) else [covers])]
    kw["owner"] = str(raw["owner"]).strip() or None if raw.get("owner") else None
    kw["note"] = str(raw["note"]) if raw.get("note") else None
    if raw.get("devices") is not None:
        kw["devices"] = _whole(raw["devices"], f"{who}: devices")
    if raw.get("replace_months") is not None:
        kw["replace_months"] = _whole(raw["replace_months"], f"{who}: replace_months")
    can = raw.get("can_change")
    if can is not None and not isinstance(can, bool):
        raise VendorError(f"{who}: can_change must be yes or no, got {can!r}")
    kw["can_change"] = can
    v = Vendor(**kw)
    if v.answered and can is None:
        raise VendorError(f"{who}: answered needs can_change: yes or no. An answer that does not say is not an answer "
                          "yet, so leave answered out and keep asking")  # fmt: skip
    if can is not None and not v.answered:
        raise VendorError(f"{who}: can_change needs the date of the answer (answered: 2027-03-31)")
    if v.committed and can is not True:
        raise VendorError(f"{who}: committed is the vendor's date for the change, so it needs can_change: yes")
    return v


def load(path: str | Path) -> Vendors:
    try:
        raw = yaml.safe_load(Path(path).read_bytes()) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise VendorError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("vendors"), list):
        raise VendorError(f"{path}: needs a 'vendors' list")
    if extra := set(raw) - {"vendors", "escalate_after_days", "plan_after_days"}:
        raise VendorError(f"{path}: unknown setting(s) {', '.join(sorted(map(str, extra)))}")
    out = Vendors([_vendor(v, i) for i, v in enumerate(raw["vendors"], 1)],
                  _whole(raw.get("escalate_after_days", ESCALATE_AFTER), "escalate_after_days", 1),
                  _whole(raw.get("plan_after_days", PLAN_AFTER), "plan_after_days", 1))  # fmt: skip
    if out.plan_after < out.escalate_after:
        raise VendorError("plan_after_days must not be less than escalate_after_days")
    names = [v.name.lower() for v in out.vendors]
    if twice := sorted({n for n in names if names.count(n) > 1}):
        raise VendorError(f"{path}: listed twice: {', '.join(twice)}")
    return out


def matches(v: Vendor, a: CryptoAsset) -> bool:
    """`covers` patterns (* and ?) against the asset's name, source, location and Docker image."""
    fields = [str(x).lower() for x in (a.name, a.source, a.location, (a.extra or {}).get("image")) if x]
    return any(fnmatch.fnmatchcase(f, c.lower()) for c in v.covers for f in fields)


def assess(v: Vendor, assets: list[CryptoAsset], today: date, settings: Vendors) -> dict[str, Any]:
    """One row of the vendor table: both dates, the deadline, the status and what to do next."""
    mine = [a for a in assets if matches(v, a)]
    affected = [a for a in mine if strength.assess(a).quantum_class == strength.QUANTUM_VULNERABLE]
    need_by = v.need_by
    if need_by is None:  # NIST's date for what the scan found; the earlier one when it found nothing
        small = not affected or any(transitions.is_small_curve(a) for a in affected)
        need_by = transitions.SMALL_CURVES_DISALLOWED if small else transitions.CLASSICAL_DISALLOWED
    start = months_before(need_by, v.replace_months)
    deadline = min(d for d in (v.notice, start) if d)
    who = v.owner or "someone"

    def by(text: str) -> str:
        return f"{who[0].upper()}{who[1:]} {text}"

    begin = "now" if start <= today else f"by {start.isoformat()}"
    if v.answered:
        if not v.can_change:
            status, todo = CANNOT, f"Plan the replacement; start {begin}."
        elif not v.committed:
            status, todo = NO_DATE, by("gets a date in writing. Until then, plan as if the answer is no.")
        elif v.committed > need_by:
            status, todo = LATE, (f"Their date is after {need_by.isoformat()}. Push for an earlier one, and plan a "
                                  f"replacement; start {begin}.")  # fmt: skip
        else:
            status, todo = ON_TRACK, "Check that it is delivered."
    elif not v.asked:
        status, todo = NOT_ASKED, by("sends the question now.")
        if deadline <= today:
            todo = by("sends the question now, and the replacement plan starts the same day.")
    else:
        days = (today - v.asked).days
        if days >= settings.plan_after or deadline <= today:
            status, todo = SILENT, "Start planning the replacement. Stop if they answer."
        elif days >= settings.escalate_after:
            status, todo = ESCALATE, by("takes it to the vendor's account manager.")
        else:
            on = v.asked + timedelta(days=settings.escalate_after)
            status, todo = WAITING, by(f"takes it to the vendor's account manager if there is no answer by "
                                       f"{on.isoformat()}.")  # fmt: skip
    what = "contract notice" if deadline == v.notice else "start replacing"
    why = ("the last day to give notice on the contract" if what == "contract notice" else
           f"to start replacing: it takes {v.replace_months} month{'' if v.replace_months == 1 else 's'} and is "
           f"needed by {need_by.isoformat()}")  # fmt: skip
    if status == ON_TRACK:  # nothing to start or to cancel: the date to watch is theirs
        deadline, what, why = v.committed, "their date", "the day the vendor promised"
    return {
        "name": v.name,
        "owner": v.owner,
        "status": status,
        "label": LABEL[status],
        "todo": todo,
        "devices": v.devices,
        "found": len(affected),
        "asked": v.asked and v.asked.isoformat(),
        "answered": v.answered and v.answered.isoformat(),
        "committed": v.committed and v.committed.isoformat(),
        "notice": v.notice and v.notice.isoformat(),
        "start_replacing": start.isoformat(),
        "deadline": deadline.isoformat(),
        "deadline_is": what,
        "deadline_why": why,
        "passed": deadline < today,
        "days_left": (deadline - today).days,
        "need_by": need_by.isoformat(),
        "unknown": (1 if v.devices is None else v.devices) if status in UNKNOWN else 0,
        "note": v.note,
    }
