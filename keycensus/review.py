"""The merge-request view of a scan: what a change adds and removes, and whether a rule gate fails.

    keycensus scan -c keycensus.yml -o out --baseline main/inventory.json --fail-on-new-rule quantum-vulnerable
    keycensus diff main/inventory.json out/inventory.json -f review --fail-on-new-rule 'quantum-*'

`--fail-on-new-rule` takes rule ids or shell-style patterns and fails (exit 3) when the change adds a finding
of a matching rule since the baseline, whatever its severity: a new quantum-vulnerable algorithm stops a
merge request even though the default pack grades `quantum-vulnerable` low. The `code` collector keeps one
asset per algorithm and repository, so one more RSA call where RSA is already used adds no finding;
`--fail-on-quantum-increase` covers that case, and fails when the number of quantum-vulnerable crypto calls
in code (outside tests) goes up. `review.md` is a short summary to post on the pull or merge request: the
gates' result, crypto calls added and removed by file, the net change in quantum-vulnerable calls, and the
new and fixed findings.
"""

from __future__ import annotations

from collections import Counter
from fnmatch import fnmatchcase

from .analysis import strength
from .diff import Diff
from .model import CryptoAsset

MAX_LINES = 20


def match_rules(patterns: list[str] | tuple[str, ...], known: set[str]) -> list[str]:
    """Patterns that match no known rule id, so the CLI can refuse a typo instead of passing every time."""
    return [p for p in patterns if not any(fnmatchcase(r, p) for r in known)]


def gated(d: Diff, patterns: list[str] | tuple[str, ...]) -> list[dict]:
    """New findings whose rule matches one of `patterns`."""
    if not patterns:
        return []
    return [f for f in d.findings_new if any(fnmatchcase(f.get("rule_id", ""), p) for p in patterns)]


def _code(inv: dict) -> dict[str, dict]:
    return {a["id"]: a for a in inv.get("assets", [])
            if a.get("source_type") == "code" and a.get("kind") == "algorithm"}  # fmt: skip


def _quantum(a: dict) -> str:
    try:
        return strength.assess(CryptoAsset.from_dict(a)).quantum_class
    except (TypeError, ValueError, KeyError):
        return strength.QUANTUM_UNKNOWN


def _sites(a: dict) -> Counter:
    """Call sites outside tests, by (file, api). Line numbers move with every edit; files and calls do not."""
    return Counter((o.get("file", "?"), o.get("api", "?")) for o in (a.get("extra") or {}).get("occurrences") or []
                   if not o.get("test"))  # fmt: skip


def _lines(a: dict, file: str, api: str) -> list[int]:
    return sorted(o.get("line", 0) for o in (a.get("extra") or {}).get("occurrences") or []
                  if o.get("file") == file and o.get("api") == api and not o.get("test"))  # fmt: skip


def _label(a: dict) -> str:
    return a.get("display_algorithm") or a.get("algorithm") or a.get("name", "?")


def code_changes(before: dict, after: dict) -> dict:
    """Per algorithm in code: call sites added and removed by file, and the quantum-vulnerable totals."""
    b, a = _code(before), _code(after)
    rows, added, removed = [], [], []
    totals = {"before": 0, "after": 0}
    for aid in sorted(b.keys() | a.keys(), key=lambda i: _label(a.get(i) or b[i])):
        old, new = b.get(aid), a.get(aid)
        ref = new or old
        q = _quantum(ref)
        sb, sa = _sites(old) if old else Counter(), _sites(new) if new else Counter()
        if q == strength.QUANTUM_VULNERABLE:
            totals["before"] += sum(sb.values())
            totals["after"] += sum(sa.values())
        if sb == sa:
            continue
        rows.append({"algorithm": _label(ref), "quantum": q, "before": sum(sb.values()), "after": sum(sa.values()),
                     "repository": (ref.get("extra") or {}).get("repository") or ref.get("location")})  # fmt: skip
        for key in sorted(sa.keys() | sb.keys()):
            n = sa[key] - sb[key]
            if n > 0:
                added.append({"algorithm": _label(ref), "quantum": q, "file": key[0], "api": key[1], "count": n,
                              "lines": _lines(new, *key)})  # fmt: skip
            elif n < 0:
                removed.append({"algorithm": _label(ref), "quantum": q, "file": key[0], "api": key[1], "count": -n})
    return {"algorithms": rows, "added": added, "removed": removed,
            "quantum_vulnerable_sites": {**totals, "net": totals["after"] - totals["before"]}}  # fmt: skip


def _q(q: str) -> str:
    return {strength.QUANTUM_VULNERABLE: "quantum-vulnerable", strength.QUANTUM_SAFE: "quantum-safe",
            strength.QUANTUM_HYBRID: "hybrid", strength.QUANTUM_REDUCED: "quantum-reduced"}.get(q, "")  # fmt: skip


def quantum_increase(before: dict, after: dict) -> int:
    """How many more quantum-vulnerable crypto calls in code (outside tests) `after` has; 0 or less is fine."""
    return code_changes(before, after)["quantum_vulnerable_sites"]["net"]


def render(before: dict, after: dict, d: Diff, patterns: list[str] | tuple[str, ...] = (),
           quantum_gate: bool = False) -> str:  # fmt: skip
    """review.md: short enough to post as a pull or merge request comment."""
    cc = code_changes(before, after)
    hit = gated(d, patterns)
    s = d.summary()
    out = ["## KeyCensus", ""]
    if patterns:
        rules = ", ".join(f"`{p}`" for p in patterns)
        if hit:
            out += [f"**Failing:** this change adds {len(hit)} finding(s) of {rules}.", ""]
        else:
            out += [f"Passing: no new finding of {rules}.", ""]
    if quantum_gate:
        net = cc["quantum_vulnerable_sites"]["net"]
        if net > 0:
            out += [f"**Failing:** this change adds {net} quantum-vulnerable crypto call(s) in code.", ""]
        else:
            out += ["Passing: no more quantum-vulnerable crypto calls in code than before.", ""]
    sev = ", ".join(f"{n} {k}" for k, n in s["findings_new_by_severity"].items() if n) or "none"
    out.append(f"New findings: {s['findings_new']} ({sev}). Fixed: {s['findings_resolved']}.")
    q = cc["quantum_vulnerable_sites"]
    if q["before"] or q["after"]:
        sign = f"+{q['net']}" if q["net"] > 0 else str(q["net"])
        out.append(f"Quantum-vulnerable crypto calls in code: {q['before']} before, {q['after']} after ({sign}).")
    out.append("")

    if cc["added"] or cc["removed"]:
        out += ["### Crypto calls in code", "", "| | Algorithm | File | Call | Count |", "|---|---|---|---|---|"]
        rows = [("added", r) for r in cc["added"]] + [("removed", r) for r in cc["removed"]]
        for what, r in rows[:MAX_LINES]:
            where = r["file"] + (":" + ",".join(map(str, r["lines"][:5])) if r.get("lines") else "")
            tag = f" ({_q(r['quantum'])})" if _q(r["quantum"]) else ""
            out.append(f"| {what} | {r['algorithm']}{tag} | `{where}` | `{r['api']}` | {r['count']} |")
        if len(rows) > MAX_LINES:
            out.append(f"| | {len(rows) - MAX_LINES} more in diff.json | | | |")
        out.append("")

    if d.findings_new:
        out += ["### New findings", ""]
        for f in d.findings_new[:MAX_LINES]:
            mark = " (gate)" if f in hit else ""
            out.append(f"- **{f.get('severity')}** `{f.get('rule_id')}`{mark}: {f.get('asset_name')}: {f.get('title')}")
        if len(d.findings_new) > MAX_LINES:
            out.append(f"- {len(d.findings_new) - MAX_LINES} more in diff.md")
        out.append("")
    if d.findings_resolved:
        out += ["### Fixed", ""]
        for f in d.findings_resolved[:10]:
            out.append(f"- `{f.get('rule_id')}`: {f.get('asset_name')}: {f.get('title')}")
        if len(d.findings_resolved) > 10:
            out.append(f"- {len(d.findings_resolved) - 10} more in diff.md")
        out.append("")
    if d.sources_broken or d.unverified:
        out.append(f"Not re-checked: {len(d.sources_broken)} source(s) failed and {len(d.unverified)} asset(s) could "
                   "not be seen, so their findings are neither new nor fixed.")  # fmt: skip
        out.append("")
    return "\n".join(out).rstrip() + "\n"
