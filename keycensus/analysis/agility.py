"""Crypto-agility: whether swapping an application's algorithms is a code change or a configuration change.

For each call in the code that selects an algorithm, the `code` collector records where the algorithm comes
from (see docs/CODE-ANALYSIS.md):

* `code`: written at the call, or passed as a literal to a wrapper function
* `constant`: a named constant
* `configuration`: read at run time from an environment variable, a configuration file or framework settings
  (Spring, .NET configuration, Django settings, `config` packages), directly or through one assignment
* `unknown`: a variable the analysis could not follow

The first two need a code change to swap; the third a configuration change. This module counts them per
code repository and, through the algorithm assets each application uses, per application. Test files do not
count. Go selects algorithms by calling a package (`sha256.New()`), not by name, so its calls are `code`.
"""

from __future__ import annotations

from typing import Any

from ..model import KIND_ALGORITHM, Inventory

ORIGINS = ("code", "constant", "configuration", "unknown")


def by_repository(inv: Inventory) -> dict[str, dict[str, int]]:
    """repository path -> calls by origin, from the code collector's assets and unresolved calls."""
    out: dict[str, dict[str, int]] = {}
    for src in inv.sources:
        if src.type != "code":
            continue
        for a in src.assets:
            ex = a.extra or {}
            if a.kind != KIND_ALGORITHM or not ex.get("repository"):
                continue
            counts = out.setdefault(ex["repository"], dict.fromkeys(ORIGINS, 0))
            for o, n in (ex.get("origins") or {}).items():
                counts[o] = counts.get(o, 0) + int(n)
        for r in src.coverage.unresolved or []:
            if r.get("test") or not r.get("repository"):
                continue
            counts = out.setdefault(r["repository"], dict.fromkeys(ORIGINS, 0))
            o = r.get("origin") or "unknown"
            counts[o] = counts.get(o, 0) + 1
    return out


def summary(counts: dict[str, int], repositories: list[str] | None = None) -> dict[str, Any] | None:
    """Counts, shares and a verdict for a set of calls; None when there are none."""
    total = sum(counts.values())
    if not total:
        return None
    in_code = counts.get("code", 0) + counts.get("constant", 0)
    config = counts.get("configuration", 0)
    known = in_code + config
    if not known:
        verdict, swap = "not known", "every call takes its algorithm from a variable the analysis could not follow"
    elif not config:
        verdict, swap = "code change", "every algorithm is set in the code"
    elif not in_code:
        verdict, swap = "configuration change", "every algorithm the analysis could follow is read from configuration"
    else:
        verdict = "mostly configuration" if config >= in_code else "mostly code"
        swap = f"{in_code} call(s) set the algorithm in code, {config} read it from configuration"
    return {
        "calls": total,
        "by_origin": {o: counts.get(o, 0) for o in ORIGINS},
        "share": {o: round(counts.get(o, 0) / total, 2) for o in ORIGINS},
        "configurable_share": round(config / known, 2) if known else None,
        "verdict": verdict,
        "why": swap,
        **({"repositories": sorted(repositories)} if repositories else {}),
    }


def for_applications(inv: Inventory) -> dict[str, dict[str, Any]]:
    """application name -> summary, over the code repositories whose algorithm assets the application uses."""
    repos = by_repository(inv)
    by_id = {a.id: a for a in inv.assets}
    out: dict[str, dict[str, Any]] = {}
    for app in inv.applications:
        used = [by_id[i] for i in app.asset_ids if i in by_id and by_id[i].source_type == "code"]
        mine = sorted({str(a.extra["repository"]) for a in used if (a.extra or {}).get("repository")})
        counts = dict.fromkeys(ORIGINS, 0)
        for r in mine:
            for o, n in repos.get(r, {}).items():
                counts[o] = counts.get(o, 0) + n
        s = summary(counts, mine)
        if s:
            out[app.name] = s
    return out
