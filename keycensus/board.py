"""One page for a board or a steering group: what we don't know yet, what is affected, who has to move, by when.

The numbers come from inventory.json and, when you keep one, vendors.yml. "We don't know yet" is a number of its own
because the others cannot be trusted while it is large. board.json keeps one line per day it was made, so the next
page shows whether that number is going down.
"""

from __future__ import annotations

import calendar
import json
import re
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any

from .analysis import executive, fix_owner, transitions
from .model import KIND_CERTIFICATE, KIND_LIBRARY, KIND_PROTOCOL, SCAN_COMPLETE, CryptoAsset, Inventory
from .vendors import CANNOT, LATE, SILENT, Vendors, assess

# The joint statement of 30 December 2026 asks for these first
IMMEDIATE_RULES = frozenset({"pairing-based-crypto", "ike-weak-algorithm"})
HISTORY = 24
_ISO = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
TREND = ("unknown", "small_curves", "vendors_unanswered")


class BoardError(ValueError):
    pass


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _immediate(inv: Inventory) -> set[str]:
    ids = {f.asset_id for f in inv.findings if f.rule_id in IMMEDIATE_RULES}
    return ids | {a.id for a in inv.assets if str(a.algorithm).upper() == "DSA"}


def _unidentified(inv: Inventory) -> list[CryptoAsset]:
    return [a for a in inv.assets if a.kind not in (KIND_PROTOCOL, KIND_LIBRARY)
            and str(a.algorithm or "unknown").lower() == "unknown"]  # fmt: skip


def _suppliers(inv: Inventory) -> set[str]:
    """Assets someone else changes, as the findings say (they know the public CAs you added to the policy)."""
    return {f.asset_id for f in inv.findings if f.fix_owner != fix_owner.YOU}


def build(inv: Inventory, vendors: Vendors | None, today: date, history: list[dict] | None = None) -> dict[str, Any]:
    ex = executive.summarize(inv, today)
    by_id = {a.id: a for a in inv.assets}
    due = next(m for m in ex["milestones"] if m["id"] == "small-curves-2027")
    small = [by_id[i] for i in due["asset_ids"] if i in by_id]
    others = _suppliers(inv)
    theirs = [a for a in small if a.id in others]
    rows = sorted((assess(v, inv.assets, today, vendors) for v in vendors.vendors),
                  key=lambda r: (r["deadline"], r["name"].lower())) if vendors else []  # fmt: skip

    unidentified = len(_unidentified(inv))
    untested = ex["endpoints"]["unprobed"]
    waiting = [r for r in rows if r["unknown"]]
    devices = sum(r["unknown"] for r in waiting)
    missed = [s.name for s in inv.sources if s.status != SCAN_COMPLETE]
    parts = []
    if devices:
        least = "at least " if any(r["devices"] is None for r in waiting) else ""
        listed = sum(1 if r["devices"] is None else r["devices"] for r in rows)
        parts.append(f"{least}{devices} of the {_n(listed, 'device')} in the vendor list, where "
                     f"{_n(len(waiting), 'vendor has', 'vendors have')} not answered")  # fmt: skip
    if unidentified:
        parts.append(f"{_n(unidentified, 'key or certificate', 'keys and certificates')} with no algorithm recorded")
    if untested:
        parts.append(f"{_n(untested, 'connection')} that could not be tested")
    unknown = devices + unidentified + untested

    now = {
        "date": today.isoformat(),
        "unknown": unknown,
        "small_curves": len(small),
        "vendors_unanswered": len(waiting),
    }
    if later := [h["date"] for h in history or [] if h["date"] > now["date"]]:
        raise BoardError(f"board.json already has numbers for {later[-1]}, after {today.isoformat()}. Use another "
                         "output directory for an older date")  # fmt: skip
    past = [h for h in history or [] if h["date"] < now["date"]]
    previous = past[-1] if past else None

    decide = []
    if previous and unknown >= previous["unknown"] and unknown:
        how = "not gone down" if unknown == previous["unknown"] else f"gone up from {previous['unknown']}"
        decide.append(
            f'"We don\'t know yet" has {how} since {previous["date"]}. Decide who brings it down and by when.'
        )
    silent = [r["name"] for r in rows if r["status"] == SILENT]
    if silent:
        decide.append(f"Fund a replacement plan for {_names(silent)}: no answer in time. Planning is not a decision "
                      "to buy.")  # fmt: skip
    stuck = [r["name"] for r in rows if r["status"] in (CANNOT, LATE)]
    if stuck:
        decide.append(f"Replace, or accept the risk in writing: {_names(stuck)}.")
    nobody = [r["name"] for r in rows if not r["owner"]]
    if nobody:
        decide.append(f"Name one person for {_names(nobody)}.")
    if missed:
        decide.append(f"Give the scan access to {_names(missed)}. This page is incomplete without "
                      f"{'it' if len(missed) == 1 else 'them'}.")  # fmt: skip
    if _immediate(inv):
        decide.append("Replace DSA, the old Diffie-Hellman groups and pairing-based cryptography first. The joint "
                      "statement of 30 December 2026 asks for that without delay.")  # fmt: skip

    return {
        "as_of": today.isoformat(),
        "scanned_at": inv.generated_at.date().isoformat(),
        "unknown": {"total": unknown, "devices": devices, "no_algorithm": unidentified, "untested": untested,
                    "sources_missed": missed, "text": _sentence(parts)},
        "immediate": len(_immediate(inv)),
        "small_curves": {"total": len(small), "yours": len(small) - len(theirs), "suppliers": len(theirs),
                         "certificates": sum(1 for a in small if a.kind == KIND_CERTIFICATE),
                         "date": due["date"], "days_left": due["days_left"]},
        "traffic": {"tested": ex["endpoints"]["probed"],
                    "protected": ex["endpoints"]["probed"] - ex["endpoints"]["classical"]},
        "later": {"total": next(m["assets"] for m in ex["milestones"] if m["id"] == "disallowed-2032"),
                  "date": transitions.CLASSICAL_DISALLOWED.isoformat()},
        "has_vendors": vendors is not None,
        "vendors": rows,
        "decide": decide,
        "previous": previous,
        "history": [*past, now][-HISTORY:],
    }  # fmt: skip


def _day(iso: str) -> str:
    """2027-12-31 as 31 Dec 2027, which reads the same everywhere."""
    d = date.fromisoformat(iso)
    return f"{d.day} {calendar.month_abbr[d.month]} {d.year}"


def _in_words(text: str) -> str:
    return _ISO.sub(lambda m: _day(m.group()), text)


def _names(names: list[str]) -> str:
    shown = names[:4] + ([f"{len(names) - 4} more"] if len(names) > 4 else [])
    return shown[0] if len(shown) == 1 else f"{', '.join(shown[:-1])} and {shown[-1]}"


def _sentence(parts: list[str]) -> str:
    return f"{_names(parts)}." if parts else ""


def read_history(path: Path) -> list[dict]:
    """The days already in board.json. An unreadable file stops the run: overwriting it would lose the trend."""
    if not path.exists():
        return []
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))["history"]
        out = [{"date": date.fromisoformat(h["date"]).isoformat(), **{k: int(h[k]) for k in TREND}} for h in rows]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BoardError(
            f"cannot read the earlier numbers in {path}: {exc!r}. Move the file away to start again"
        ) from exc
    return sorted(out, key=lambda h: h["date"])


def render_html(b: dict[str, Any]) -> str:
    from .exporters.html_report import _env  # noqa: PLC0415

    page = resources.files("keycensus.templates").joinpath("board.html").read_text(encoding="utf-8")
    env = _env()
    env.filters["words"] = _in_words
    return env.from_string(page).render(b=b)


def render_text(b: dict[str, Any]) -> str:
    u, s, t = b["unknown"], b["small_curves"], b["traffic"]
    was = f" (was {b['previous']['unknown']} on {b['previous']['date']})" if b["previous"] else ""
    lines = [f"We don't know yet: {u['total']}{was}"]
    if u["text"]:
        lines.append(f"  {u['text']}")
    if u["sources_missed"]:
        lines.append(f"  Not fully scanned: {_names(u['sources_missed'])}")
    lines.append(
        f"Affected by NIST's {s['date']} date: {s['total']} ({s['yours']} yours, {s['suppliers']} a supplier's)"
    )
    if b["immediate"]:
        lines.append(f"To replace without delay: {b['immediate']}")
    if t["tested"]:
        lines.append(f"Connections with post-quantum protection: {t['protected']} of {t['tested']}")
    if b["vendors"]:
        lines += ["", "Vendors, earliest deadline first:"]
        for r in b["vendors"]:
            when = f"{r['deadline']}{' (passed)' if r['passed'] else ''}"
            lines.append(f"  {when}  {r['name']} ({r['owner'] or 'nobody named'}): {r['label']}. {r['todo']}")
    if b["decide"]:
        lines += ["", "To decide:", *(f"  {i}. {x}" for i, x in enumerate(b["decide"], 1))]
    return "\n".join(lines)
