"""Triage: from findings to a remediation plan a person can act on.

For one asset, or the worst assets in an inventory, a plan says who owns the fix, what breaks if the key or
certificate changes, which findings belong together, when it is due, the steps, how to check it is done, and
a draft ticket. It is built from inventory.json alone, with no model and no network, so the same input
always gives the same plan and anyone can check it. It writes text and never changes a system.

Owners come, in order of confidence, from the applications linked to the asset (their declared owner), from
CODEOWNERS for code findings (recorded by the code collector at scan time), and from the principals a key
store authorises or an audit log saw (`used_by`, observed use). With none of these the plan says so, since
an asset nobody owns is a finding in itself.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P4"}
# fix-now severities: due on the day of the scan
NOW = {"critical", "high"}
CHROME_P256_DATE = "2027-03-15"
QUANTUM_RULES = {"quantum-vulnerable", "quantum-vulnerable-encryption", "quantum-vulnerable-key-exchange"}


class TriageError(ValueError):
    pass


def _scan_date(d: dict) -> str:
    return str(d.get("generated_at") or date.today().isoformat())[:10]


def _findings(d: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in d.get("findings") or []:
        out.setdefault(f.get("asset_id"), []).append(f)
    for fs in out.values():
        fs.sort(key=lambda f: (SEVERITY_RANK.get(f.get("severity"), 9), f.get("rule_id") or ""))
    return out


def _worst(findings: list[dict]) -> str | None:
    return min((f.get("severity") for f in findings), key=lambda s: SEVERITY_RANK.get(s, 9), default=None)


def _owners(d: dict, a: dict) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(who: str | None, how: str) -> None:
        if who and who not in seen:
            seen.add(who)
            out.append({"owner": who, "from": how})

    extra = a.get("extra") or {}
    if extra.get("owner_from") == "keycensus UI":  # a person recorded it: it comes first
        add(extra.get("owner"), "keycensus UI")
    apps = {x.get("name"): x for x in d.get("applications") or []}
    for name in a.get("applications") or []:
        app = apps.get(name) or {}
        add(app.get("owner"), f"application {name}")
    for who in (a.get("extra") or {}).get("codeowners") or []:
        add(who, "CODEOWNERS")
    return out


def _blast_radius(d: dict, a: dict) -> dict[str, Any]:
    aid = a.get("id")
    consumers = sorted({c.get("id") for c in a.get("used_by") or [] if c.get("id")})
    observed = []
    for u in a.get("observed_use") or []:
        observed += [
            p.get("id") for p in u.get("principals") or [] if p.get("id") and not p.get("denied") == p.get("events")
        ]
    ident = next((i for i in d.get("identities") or [] if aid in (i.get("asset_ids") or [])), None)
    elsewhere = [o for o in (ident or {}).get("observations") or [] if o.get("asset_id") != aid]
    names = {x.get("id"): x.get("name") for x in d.get("assets") or []}
    related = []
    for r in d.get("relationships") or []:
        if aid in (r.get("from"), r.get("to")):
            other = r.get("to") if r.get("from") == aid else r.get("from")
            related.append({"relation": r.get("type"), "asset_id": other, "name": names.get(other)})
    occ = (a.get("extra") or {}).get("occurrences") or []
    return {
        "applications": list(a.get("applications") or []),
        "authorised_consumers": consumers,
        "observed_callers": sorted(set(observed)),
        "same_key_or_certificate_elsewhere": [
            {k: o.get(k) for k in ("asset_id", "source", "location") if o.get(k) is not None} for o in elsewhere],
        "related_assets": related[:25],
        "code_locations": [f"{o.get('file')}:{o.get('line')}" for o in occ[:25]],
    }  # fmt: skip


def _due(d: dict, a: dict, findings: list[dict]) -> dict[str, str]:
    scanned = _scan_date(d)
    rules = {f.get("rule_id") for f in findings}
    worst = _worst(findings)
    candidates: list[tuple[str, str]] = []
    if worst in NOW:
        candidates.append((scanned, f"{worst} finding: fix now"))
    if rules & {"cert-expiring-soon", "cert-expiring-critical"} and a.get("expires"):
        candidates.append((str(a["expires"])[:10], "the certificate expires"))
    if "chrome-p256-ca" in rules:
        titles = " ".join(f.get("title") or "" for f in findings if f.get("rule_id") == "chrome-p256-ca")
        first = min(re.findall(r"\d{4}-\d{2}-\d{2}", titles) or [CHROME_P256_DATE])
        who = "Windows stops" if first < CHROME_P256_DATE else "browsers stop"
        candidates.append((first, f"{who} trusting P-256 CA keys"))
    if rules & QUANTUM_RULES:
        for m in (d.get("executive") or {}).get("milestones") or []:
            if a.get("id") in (m.get("asset_ids") or []):
                due = scanned if m.get("id") == "now" else str(m.get("date"))
                candidates.append((due, m.get("title") or m.get("id") or "post-quantum date"))
                break
    if not candidates:
        return {"date": "", "why": "no date: fix with the next planned change"}
    when, why = min(candidates)
    return {"date": when, "why": why}


def _related(d: dict, a: dict, findings: list[dict], by_asset: dict[str, list[dict]]) -> list[dict]:
    """The same problem on other assets: worth fixing in the same change."""
    names = {x.get("id"): x.get("name") for x in d.get("assets") or []}
    out = []
    for rule in sorted({f.get("rule_id") for f in findings if f.get("severity") != "info"}):
        others = sorted(aid for aid, fs in by_asset.items() if aid != a.get("id") and any(
            f.get("rule_id") == rule for f in fs))  # fmt: skip
        if others:
            out.append({"rule_id": rule, "other_assets": len(others), "examples": [names.get(x) for x in others[:5]]})
    return out


def _steps(findings: list[dict], owners: list[dict], blast: dict[str, Any]) -> list[str]:
    steps: list[str] = []
    if not owners:
        ask = blast["authorised_consumers"] + blast["observed_callers"]
        steps.append("Find the owner: link the asset to its application (`applications:` in the config, or a CMDB "
                     "export) so the next scan names who fixes it."
                     + (f" Start with whoever runs {', '.join(ask[:3])}." if ask else ""))  # fmt: skip
    users = blast["applications"] + blast["authorised_consumers"] + blast["observed_callers"]
    if users:
        steps.append(
            "Agree a change window with everything that uses it: "
            + ", ".join(users[:8])
            + (f" and {len(users) - 8} more" if len(users) > 8 else "")
            + "."
        )
    if blast["same_key_or_certificate_elsewhere"]:
        steps.append(f"Change every copy: the same key or certificate is in "
                     f"{len(blast['same_key_or_certificate_elsewhere'])} other place(s).")  # fmt: skip
    seen: set[str] = set()
    for f in findings:
        r = (f.get("remediation") or "").strip()
        if r and f.get("severity") != "info" and r not in seen:
            seen.add(r)
            steps.append(r)
    return steps


def plan_for(d: dict, asset_id: str, by_asset: dict[str, list[dict]] | None = None) -> dict[str, Any]:
    """The remediation plan for one asset."""
    a = next((x for x in d.get("assets") or [] if x.get("id") == asset_id), None)
    if a is None:
        raise TriageError(f"no asset {asset_id!r} in the inventory")
    by_asset = by_asset if by_asset is not None else _findings(d)
    findings = by_asset.get(asset_id, [])
    owners = _owners(d, a)
    blast = _blast_radius(d, a)
    worst = _worst(findings)
    due = _due(d, a, findings)
    steps = _steps(findings, owners, blast)
    rules = sorted({f.get("rule_id") for f in findings if f.get("severity") != "info"})
    theirs = next((f for f in findings if (f.get("fix_owner") or "you") != "you"), None)
    plan = {
        "fix_owner": (theirs or {}).get("fix_owner") or "you",
        "fix_owner_why": (theirs or {}).get("fix_owner_why"),
        "asset": {
            k: a.get(k)
            for k in ("id", "name", "kind", "display_algorithm", "source", "source_type", "location", "expires")
        },  # fmt: skip
        "priority": PRIORITY.get(worst or "info", "P4"),
        "worst_severity": worst,
        "due": due,
        "owners": owners,
        "owner_known": bool(owners),
        "blast_radius": blast,
        "findings": [
            {k: f.get(k) for k in ("rule_id", "severity", "title", "detail", "remediation", "controls")}
            for f in findings
        ],  # fmt: skip
        "related": _related(d, a, findings, by_asset),
        "steps": steps,
        "done_when": (
            f"A complete scan no longer reports {', '.join(rules)} on {a.get('id')}."
            if rules
            else "Nothing to fix: only informational findings."
        ),  # fmt: skip
        "verified": all(f.get("verified", True) for f in findings),
    }
    plan["ticket"] = ticket(plan, d)
    return plan


def queue(d: dict, min_severity: str = "high", limit: int = 10, everyone: bool = False) -> list[dict[str, Any]]:
    """Plans for the assets that need work first: worst finding, then how much uses them, then name. Only
    findings that are yours to fix, unless `everyone` (trust-store roots, bundled CA files, public CAs' and
    provider-managed certificates and keys are someone else's; see analysis/fix_owner.py)."""
    cut = SEVERITY_RANK.get(min_severity, 1)
    by_asset = _findings(d)
    assets = {x.get("id"): x for x in d.get("assets") or []}
    ranked = []
    for aid, fs in by_asset.items():
        if not everyone:
            fs = [f for f in fs if (f.get("fix_owner") or "you") == "you"]
        worst = _worst(fs)
        if aid not in assets or SEVERITY_RANK.get(worst, 9) > cut:
            continue
        a = assets[aid]
        reach = len(a.get("applications") or []) + len(a.get("used_by") or [])
        ranked.append((SEVERITY_RANK.get(worst, 9), -reach, -len(fs), str(a.get("name")), aid))
    ranked.sort()
    return [plan_for(d, aid, by_asset) for *_, aid in ranked[:limit]]


def ticket(plan: dict[str, Any], d: dict) -> dict[str, str]:
    a = plan["asset"]
    main = next((f for f in plan["findings"] if f["severity"] != "info"), None) or (plan["findings"] or [{}])[0]
    title = f"[{plan['priority']}] {a['name']}: {main.get('title') or 'review'}"
    lines = [f"## {title}", ""]
    lines.append(f"**Asset:** {a['name']} ({a.get('display_algorithm') or a.get('kind')}) in {a['source']}"
                 + (f", {a['location']}" if a.get("location") else "") + f". keycensus id `{a['id']}`.")  # fmt: skip
    lines.append(f"**Due:** {plan['due']['date'] or 'no fixed date'} ({plan['due']['why']}).")
    if plan["fix_owner"] != "you":
        lines.append(f"**Whose fix:** not yours: {plan['fix_owner_why'] or plan['fix_owner']}. Track it; do not "
                     "try to change it yourself.")  # fmt: skip
    if plan["owners"]:
        lines.append("**Owner:** " + "; ".join(f"{o['owner']} (from {o['from']})" for o in plan["owners"]) + ".")
    else:
        lines.append("**Owner:** unknown. Nothing links this asset to an application or a team yet.")
    b = plan["blast_radius"]
    impact = []
    if b["applications"]:
        impact.append("applications " + ", ".join(b["applications"]))
    if b["authorised_consumers"]:
        impact.append(f"{len(b['authorised_consumers'])} authorised consumer(s)")
    if b["observed_callers"]:
        impact.append(f"{len(b['observed_callers'])} caller(s) seen in audit logs")
    if b["same_key_or_certificate_elsewhere"]:
        impact.append(f"{len(b['same_key_or_certificate_elsewhere'])} other copies")
    if b["code_locations"]:
        impact.append(f"{len(b['code_locations'])} place(s) in code")
    lines.append("**What uses it:** " + ("; ".join(impact) if impact else "nothing recorded") + ".")
    lines += ["", "### Findings", ""]
    for f in plan["findings"]:
        controls = f" ({', '.join(f['controls'])})" if f.get("controls") else ""
        lines.append(f"- {f['severity']}: {f['title']}{controls}. {f.get('detail') or ''}".rstrip())
    if plan["related"]:
        lines += ["", "### Same problem elsewhere", ""]
        for r in plan["related"]:
            ex = ", ".join(x for x in r["examples"] if x)
            lines.append(f"- `{r['rule_id']}` on {r['other_assets']} other asset(s)" + (f", e.g. {ex}" if ex else ""))
    lines += ["", "### Steps", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(plan["steps"], 1)]
    if b["code_locations"]:
        lines += ["", "### Where in code", ""] + [f"- `{x}`" for x in b["code_locations"][:10]]
    lines += ["", "### Done when", "", plan["done_when"]]
    if not plan["verified"]:
        lines += ["", "Note: the source holding this asset was not fully scanned this time; the findings are carried "
                  "forward from an earlier scan."]  # fmt: skip
    lines += ["", f"_Drafted by keycensus from the scan of {_scan_date(d)}, policy {d.get('policy') or 'default'}. "
              "Review before filing._"]  # fmt: skip
    return {"title": title, "body": "\n".join(lines) + "\n"}


def render_markdown(plans: list[dict[str, Any]]) -> str:
    if not plans:
        return "Nothing to triage at this severity.\n"
    return "\n---\n\n".join(p["ticket"]["body"] for p in plans)
