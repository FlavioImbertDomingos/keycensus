"""The findings as a short list of things to do: what repeats is one step, with every place it applies to.

A scan reports one finding per asset, which is right for a record and hard to act on: the same old OpenSSL in
twenty container images is twenty findings that read alike. Here they are one step, "update these images", with
one line per image, the servers it is on and the containers that run it.

Steps cover what the executive summary calls a problem: your critical and high findings, then medium ones that are
not quantum planning. Images no container uses come last. Nothing is left out of the findings list itself.
"""

from __future__ import annotations

from typing import Any

from ..model import KIND_ALGORITHM, KIND_LIBRARY, CryptoAsset, Finding, Inventory
from . import image_advice
from .brief import QUANTUM_RULES, SEVERITY_RANK

UNUSED_IMAGE = "crypto-library-unused-image"
MAX_CALLS = 10  # file:line per step; the findings list and SARIF have them all
IMAGE_RULES = ("crypto-library-end-of-support", UNUSED_IMAGE)


def _is_step(f: Finding) -> bool:
    if f.fix_owner != "you":
        return False
    if f.severity in ("critical", "high") or f.rule_id == UNUSED_IMAGE:
        return True
    return f.severity == "medium" and f.rule_id not in QUANTUM_RULES


def _host(source: str) -> str:
    """The server in a merged report's `<part>: <source>`, else the source."""
    return source.partition(": ")[0]


def _image(f: Finding, a: CryptoAsset | None) -> str | None:
    if a is None or a.kind != KIND_LIBRARY or f.rule_id not in IMAGE_RULES:
        return None
    return (a.extra or {}).get("image")


def _add(row: dict[str, Any], key: str, value: str) -> None:
    if value and value not in row[key]:
        row[key].append(value)


def _where(a: CryptoAsset | None) -> list[str]:
    """Where to look: for a crypto call in code the file and line of each, else the asset's location."""
    if a is None:
        return []
    calls = (a.extra or {}).get("occurrences") or [] if a.kind == KIND_ALGORITHM else []
    if not calls:
        return [a.location or ""]
    seen = [f"{c.get('file')}:{c.get('line')}" for c in calls[:MAX_CALLS]]
    more = ((a.extra or {}).get("occurrence_count") or len(calls)) - len(seen)
    return seen + ([f"{more} more"] if more > 0 else [])


def _plural(n: int, one: str) -> str:
    return one if n == 1 else one + "s"


def _image_step(rule: str, n: int) -> tuple[str, str]:
    if rule == UNUSED_IMAGE:
        return (f"Remove or update {n} Docker {_plural(n, 'image')} no container uses",
                "Delete each one you do not need with docker image rm. If you will use it again, pull or rebuild it "
                "first: its OpenSSL is past its end of support.")  # fmt: skip
    return (f"Update {n} Docker {_plural(n, 'image')} with an OpenSSL past its end of support",
            "Each line says what to change for that image. Do the small websites first and the databases last, one at "
            "a time, checking each before the next. Keep the old image until the new one works. Then scan "
            "again.")  # fmt: skip


def steps(inv: Inventory) -> list[dict[str, Any]]:
    """Each: title, severity, do, findings (how many), places [{name, details, on, containers, in_use}]."""
    by_id = {a.id: a for a in inv.assets}
    groups: dict[tuple, dict[str, Any]] = {}
    for f in inv.findings:
        if not _is_step(f):
            continue
        a = by_id.get(f.asset_id)
        image = _image(f, a)
        key = (f.severity, f.rule_id, "image") if image else (f.severity, f.rule_id, f.remediation)
        g = groups.setdefault(key, {"rule_id": f.rule_id, "severity": f.severity, "titles": [], "do": f.remediation,
                                    "image": bool(image), "findings": 0, "rows": {}})  # fmt: skip
        g["findings"] += 1
        if f.title not in g["titles"]:
            g["titles"].append(f.title)
        where = image or (a.location if a else None) or ""
        row = g["rows"].setdefault(image or (f.asset_name, where), {
            "name": image or f.asset_name, "details": [], "on": [], "containers": [], "in_use": None,
            "do": "", "commands": [], "code": a is not None and a.kind == KIND_ALGORITHM})  # fmt: skip
        for place in [f.asset_name] if image else _where(a):
            _add(row, "details", place)
        _add(row, "on", _host(f.source))
        if image and a is not None:
            advice = {"do": "", "commands": []} if f.rule_id == UNUSED_IMAGE else image_advice.advise(a)
            row["do"] = max(row["do"], advice["do"], key=len) if not row["commands"] else row["do"]
            for cmd in advice["commands"]:
                _add(row, "commands", f"# on {_host(f.source)}\n{cmd}" if ": " in f.source else cmd)
            used = (a.extra or {}).get("image_in_use")
            row["in_use"] = used if row["in_use"] is None else row["in_use"] or used
            for c in (a.extra or {}).get("containers") or []:
                _add(row, "containers", c)
    out = []
    for g in groups.values():
        places = sorted(g["rows"].values(), key=lambda r: (r["in_use"] is False, r["name"]))
        if g["image"]:
            title, do = _image_step(g["rule_id"], len(places))
        else:
            more = len(g["titles"]) - 1
            title = g["titles"][0] + (f", and {more} more like it" if more else "")
            do = g["do"]
        out.append({"rule_id": g["rule_id"], "severity": g["severity"], "title": title, "do": do,
                    "images": g["image"],
                    "findings": g["findings"], "places": places})  # fmt: skip
    return sorted(out, key=lambda s: (s["rule_id"] == UNUSED_IMAGE, SEVERITY_RANK.get(s["severity"], 9),
                                      -s["findings"], s["title"]))  # fmt: skip
