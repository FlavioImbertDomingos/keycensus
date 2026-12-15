#!/usr/bin/env python3
"""Generates grafana/dashboards/keycensus.json. Edit this, not the JSON.

python grafana/build_dashboard.py

Every series it queries comes from keycensus.exporters.prometheus; tests/test_dashboard.py checks that the
JSON is what this script writes and that each metric it names is one keycensus exports.

Rows, top to bottom: the estate at a glance; findings; post-quantum; sources and coverage (was the scan
complete?); what changed; payment HSMs (MFK per unit, fleet and ceremony agreement, stored keys that do not
reconcile); certificates and keys (expiry and age, per asset); applications and observed use. The `source` variable narrows every panel whose series carry a source label.
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).parent / "dashboards" / "keycensus.json"
DS = {"type": "prometheus", "uid": "prometheus"}
SRC = 'source=~"$source"'
SEV_COLORS = {"critical": "dark-red", "high": "orange", "medium": "yellow", "low": "blue", "info": "text"}
_id = 0


def nid():
    global _id
    _id += 1
    return _id


def target(expr, legend="__auto", instant=False, table=False, ref=None):
    t = {"datasource": DS, "expr": expr, "legendFormat": legend, "refId": ref or f"R{nid()}"}
    if instant:
        t["instant"] = True
        t["range"] = False
    if table:
        t["format"] = "table"
    return t


def thresholds(*steps):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def panel(kind, title, x, y, w, h, targets, defaults=None, options=None, **extra):
    p = {"id": nid(), "type": kind, "title": title, "gridPos": {"x": x, "y": y, "w": w, "h": h}, "datasource": DS,
         "targets": targets, "fieldConfig": {"defaults": defaults or {}, "overrides": extra.pop("overrides", [])},
         "options": options or {}}  # fmt: skip
    p.update(extra)
    return p


def row(title, y):
    return {"id": nid(), "type": "row", "title": title, "collapsed": False, "panels": [],
            "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}}  # fmt: skip


def stat(title, expr, x, y, w=3, h=4, thr=None, unit=None, no_value="0", description=None, decimals=None):
    d = {"thresholds": thr or thresholds(("green", None)), "noValue": no_value}
    if unit:
        d["unit"] = unit
    if decimals is not None:
        d["decimals"] = decimals
    p = panel("stat", title, x, y, w, h, [target(expr, instant=True)], d,
              {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "none",
               "textMode": "value"})  # fmt: skip
    if description:
        p["description"] = description
    return p


def severity_overrides():
    return [{"matcher": {"id": "byName", "options": s},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
            for s, c in SEV_COLORS.items()]  # fmt: skip


def timeseries(title, targets, x, y, w=12, h=8, stack=False, unit=None, overrides=None, description=None):
    d = {"custom": {"drawStyle": "line", "lineWidth": 2, "fillOpacity": 15, "spanNulls": True,
                    "stacking": {"mode": "normal" if stack else "none"}}}  # fmt: skip
    if unit:
        d["unit"] = unit
    p = panel("timeseries", title, x, y, w, h, targets, d,
              {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull"]},
               "tooltip": {"mode": "multi", "sort": "desc"}}, overrides=overrides or [])  # fmt: skip
    if description:
        p["description"] = description
    return p


def bars(title, expr, legend, x, y, w=12, h=8, color="blue", description=None):
    p = panel("bargauge", title, x, y, w, h, [target(expr, legend, instant=True)],
              {"color": {"mode": "fixed", "fixedColor": color}, "min": 0, "noValue": "none"},
              {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": False, "valueMode": "text",
               "reduceOptions": {"calcs": ["lastNotNull"], "values": False}, "minVizHeight": 14,
               "maxVizHeight": 22, "sizing": "manual"})  # fmt: skip
    if description:
        p["description"] = description
    return p


def piechart(title, expr, legend, x, y, w=6, h=8):
    return panel("piechart", title, x, y, w, h, [target(expr, legend, instant=True)], {"noValue": "none"},
                 {"reduceOptions": {"calcs": ["lastNotNull"]}, "pieType": "donut",
                  "legend": {"displayMode": "table", "placement": "right", "values": ["value", "percent"]}})  # fmt: skip


def table(title, targets, x, y, w=24, h=8, rename=None, hide=(), sort=None, overrides=None, merge=False,
          description=None, no_value="none"):  # fmt: skip
    """Instant queries in table format: one row per series, one column per label."""
    exclude = {k: True for k in ("Time", "__name__", "job", "instance", *hide)}
    tr = []
    if merge:
        tr.append({"id": "merge", "options": {}})
    tr.append({"id": "organize", "options": {"excludeByName": exclude, "renameByName": rename or {}}})
    if sort:
        tr.append({"id": "sortBy", "options": {"sort": [{"field": sort[0], "desc": sort[1]}]}})
    p = panel("table", title, x, y, w, h, targets, {"noValue": no_value, "custom": {"filterable": True}},
              {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}, overrides=overrides or [],
              transformations=tr)  # fmt: skip
    if description:
        p["description"] = description
    return p


def by_name(name, *props):
    return {"matcher": {"id": "byName", "options": name}, "properties": list(props)}


def cell_color(thr, mode="color-background"):
    return [{"id": "custom.cellOptions", "value": {"type": mode}}, {"id": "thresholds", "value": thr}]


def mappings(values: dict):
    return {"id": "mappings", "value": [{"type": "value", "options": {
        str(k): {"text": t, "color": c, "index": i} for i, (k, (t, c)) in enumerate(values.items())}}]}  # fmt: skip


sev = lambda s: f'keycensus_findings_by_severity{{severity="{s}"}}'  # noqa: E731

panels: list[dict] = []
y = 0

# ------------------------------------------------------------------ the estate at a glance
panels.append(row("Estate", y))
y += 1
panels += [
    stat("Distinct keys and certificates", "keycensus_assets_distinct", 0, y,
         description="One per identity: the same certificate in three places counts once."),
    stat("Critical findings", sev("critical"), 3, y, thr=thresholds(("green", None), ("dark-red", 1))),
    stat("High findings", sev("high"), 6, y, thr=thresholds(("green", None), ("orange", 1))),
    stat("Medium findings", sev("medium"), 9, y, thr=thresholds(("green", None), ("yellow", 1))),
    stat("Quantum-vulnerable", "keycensus_quantum_vulnerable_ratio", 12, y, unit="percentunit", decimals=0,
         thr=thresholds(("green", None), ("yellow", 0.25), ("orange", 0.5)),
         description="Share of keys and certificates a quantum computer could break (RSA, ECC, DH)."),
    stat("Sources complete", "count(keycensus_source_complete == 2) / count(keycensus_source_complete)", 15, y,
         unit="percentunit", decimals=0, thr=thresholds(("red", None), ("orange", 0.5), ("green", 1)),
         description="Sources whose whole scope was scanned. A partial or failed source means the counts above "
                     "are a floor, not a total."),
    stat("Last scan", "time() - keycensus_last_scan_timestamp_seconds", 18, y, unit="s", no_value="never",
         thr=thresholds(("green", None), ("orange", 86400), ("red", 172800)), decimals=0,
         description="How long ago `keycensus serve` last finished a scan."),
    stat("Changes to look at now", 'sum(keycensus_changes_last_scan{urgency="page"}) or vector(0)', 21, y,
         thr=thresholds(("green", None), ("red", 1)),
         description="Changes in the last rescan classified as page: a key became exportable, a new critical "
                     "finding, a source that stopped answering. See docs/DIFF.md."),
]  # fmt: skip
y += 4

# ------------------------------------------------------------------ findings
panels.append(row("Findings", y))
y += 1
panels += [
    timeseries("Open findings by severity",
               [target(f"sum by (severity) (keycensus_findings{{{SRC}}})", "{{severity}}")], 0, y, stack=True,
               overrides=severity_overrides()),
    bars("Open findings by rule", f"sort_desc(sum by (rule) (keycensus_findings{{{SRC}}}))", "{{rule}}", 12, y,
         color="orange", description="Every rule with an open finding, most first. `keycensus policy show` "
                                     "explains each rule."),
]  # fmt: skip
y += 8
panels.append(table(
    "Open findings by source and rule",
    [target(f"sort_desc(keycensus_findings{{{SRC}}})", instant=True, table=True)], 0, y, h=8,
    rename={"Value": "Findings", "rule": "Rule", "severity": "Severity", "source": "Source"},
    sort=("Findings", True),
    overrides=[by_name("Severity", {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                       mappings({s: (s, c) for s, c in SEV_COLORS.items()}))],
))  # fmt: skip
y += 8

# ------------------------------------------------------------------ post-quantum
panels.append(row("Post-quantum", y))
y += 1
panels += [
    piechart("Post-quantum readiness", f"sum by (quantum_class) (keycensus_assets{{{SRC}}})", "{{quantum_class}}",
             0, y),
    bars("Assets by algorithm", f"sort_desc(sum by (algorithm) (keycensus_assets{{{SRC}}}))", "{{algorithm}}",
         6, y, w=9),
    table("PQC dates: what has to move before each",
          [target("keycensus_pqc_milestone_days_left", instant=True, table=True, ref="A"),
           target('sum by (milestone, date) (keycensus_pqc_milestone_assets{kind="asset"})', instant=True,
                  table=True, ref="B"),
           target('sum by (milestone, date) (keycensus_pqc_milestone_assets{kind="endpoint"})', instant=True,
                  table=True, ref="C")],
          15, y, w=9, merge=True, sort=("Days left", False),
          rename={"Value #A": "Days left", "Value #B": "Keys and certificates", "Value #C": "Endpoints",
                  "milestone": "Milestone", "date": "Date"},
          overrides=[by_name("Days left", *cell_color(thresholds(("red", None), ("orange", 0), ("yellow", 365),
                                                               ("green", 1095))))],
          description="From NIST IR 8547 and CNSA 2.0 (docs/PQC-TIMELINE.md). Negative days: the date has passed."),
]  # fmt: skip
y += 8

# ------------------------------------------------------------------ sources and coverage
panels.append(row("Sources and coverage", y))
y += 1
panels += [
    table("Sources",
          [target(f"max by (source, type) (keycensus_source_complete{{{SRC}}})", instant=True, table=True, ref="A"),
           target(f"max by (source, type) (keycensus_source_assets{{{SRC}}})", instant=True, table=True, ref="B"),
           target(f"max by (source, type) (keycensus_source_duration_seconds{{{SRC}}})", instant=True,
                  table=True, ref="C"),
           target(f"max by (source) (keycensus_source_assets_not_observed{{{SRC}}})", instant=True, table=True,
                  ref="D")],
          0, y, w=14, h=9, merge=True, sort=("Status", False),
          rename={"Value #A": "Status", "Value #B": "Assets", "Value #C": "Scan time", "Value #D": "Not observed",
                  "source": "Source", "type": "Type"},
          overrides=[
              by_name("Status", {"id": "custom.cellOptions", "value": {"type": "color-background"}},
                      mappings({2: ("complete", "green"), 1: ("partial", "orange"), 0: ("failed", "red")})),
              by_name("Scan time", {"id": "unit", "value": "s"}, {"id": "decimals", "value": 1}),
              by_name("Not observed", *cell_color(thresholds(("transparent", None), ("orange", 1)))),
          ],
          description="Not observed: assets carried forward from the last scan because this one could not look. "
                      "They are not reported as removed."),
    table("Coverage gaps: what a source could not scan",
          [target(f'keycensus_source_coverage{{{SRC}, state=~"denied|unavailable|error"}} > 0', instant=True,
                  table=True)],
          14, y, w=10, h=9, sort=("Items", True),
          rename={"Value": "Items", "source": "Source", "scope": "Scope", "state": "Why"},
          overrides=[by_name("Why", {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                             mappings({"denied": ("denied", "red"), "unavailable": ("unavailable", "orange"),
                                       "error": ("error", "red")}))],
          description="`keycensus doctor` names the permission or setting that fixes each one.",
          no_value="no gaps"),
]  # fmt: skip
y += 9

# ------------------------------------------------------------------ what changed
panels.append(row("What changed", y))
y += 1
panels += [
    timeseries("Changes per hour by urgency", [target("sum by (urgency) (increase(keycensus_change_total[1h]))",
                                                       "{{urgency}}")], 0, y, stack=True,
               overrides=[by_name("page", {"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}),
                          by_name("digest", {"id": "color", "value": {"mode": "fixed", "fixedColor": "yellow"}}),
                          by_name("ignore", {"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}})],
               description="Each rescan is diffed against the one before. page: look now; digest: review weekly; "
                           "ignore: good news or noise."),
    table("Changes in the last rescan",
          [target("keycensus_changes_last_scan > 0", instant=True, table=True)], 12, y, w=12,
          rename={"Value": "Count", "kind": "Change", "urgency": "Urgency"}, sort=("Count", True),
          overrides=[by_name("Urgency", {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                             mappings({"page": ("page", "red"), "digest": ("digest", "yellow"),
                                       "ignore": ("ignore", "green")}))],
          no_value="no changes"),
]  # fmt: skip
y += 8

# ------------------------------------------------------------------ payment HSMs
panels.append(row("Payment HSMs", y))
y += 1
OK_BAD = mappings({1: ("yes", "green"), 0: ("NO", "red")})
panels += [
    stat("HSM units", f"count(keycensus_hsm_mfk_info{{{SRC}}})", 0, y, w=4, no_value="none",
         description="Atalla units that answered on their host port in the last scan."),
    stat("Units off the fleet MFK", f"count(keycensus_hsm_mfk_matches_fleet{{{SRC}}} == 0) or vector(0)", 4, y,
         w=4, thr=thresholds(("green", None), ("dark-red", 1)),
         description="Units whose MFK check digits differ from the other units of the same source. AKBs made on "
                     "one will not open on the other."),
    stat("Units off the ceremony record", f"count(keycensus_hsm_mfk_matches_ceremony{{{SRC}}} == 0) or vector(0)",
         8, y, w=4, thr=thresholds(("green", None), ("dark-red", 1)),
         description="Units whose MFK is not the one on the ceremony record (expect_mfk_check)."),
    stat("Pending MFK loaded", f"sum(keycensus_hsm_pending_mfk_loaded{{{SRC}}}) or vector(0)", 12, y, w=4,
         thr=thresholds(("green", None), ("orange", 1)),
         description="An MFK change under way, or one started and left."),
    stat("Self test failed", f"count(keycensus_hsm_self_test_ok{{{SRC}}} == 0) or vector(0)", 16, y, w=4,
         thr=thresholds(("green", None), ("dark-red", 1))),
    stat("Stored keys not reconciling", f'sum(keycensus_hsm_working_keys{{{SRC}, reconciled="no"}}) or vector(0)',
         20, y, w=4, thr=thresholds(("green", None), ("red", 1)),
         description="AKBs from the key inventory that did not give their recorded check digits on every unit."),
]  # fmt: skip
y += 4
panels += [
    table("Units: identity and MFK",
          [target(f"keycensus_hsm_mfk_info{{{SRC}}}", instant=True, table=True, ref="A"),
           target(f"keycensus_hsm_mfk_matches_fleet{{{SRC}}}", instant=True, table=True, ref="B"),
           target(f"keycensus_hsm_mfk_matches_ceremony{{{SRC}}}", instant=True, table=True, ref="C"),
           target(f"keycensus_hsm_self_test_ok{{{SRC}}}", instant=True, table=True, ref="D")],
          0, y, w=14, h=8, merge=True, hide=("Value #A",), sort=("Same MFK as fleet", False),
          rename={"source": "Fleet", "hsm": "Unit", "serial": "Serial", "product": "Product", "software": "Software",
                  "check_digits": "MFK check digits", "pending_check_digits": "Pending MFK",
                  "Value #B": "Same MFK as fleet", "Value #C": "Matches ceremony", "Value #D": "Self test"},
          overrides=[by_name(n, {"id": "custom.cellOptions", "value": {"type": "color-background"}}, OK_BAD)
                     for n in ("Same MFK as fleet", "Matches ceremony", "Self test")],
          description="One row per unit. Check digits are meant to be shared: they are what the ceremony form and "
                      "partner key letters carry.", no_value="no payment HSMs scanned"),
    table("Stored keys by usage",
          [target(f"sum by (usage, reconciled) (keycensus_hsm_working_keys{{{SRC}}})", instant=True, table=True)],
          14, y, w=10, h=8, sort=("Keys", True),
          rename={"usage": "Usage", "reconciled": "Reconciles on every unit", "Value": "Keys"},
          overrides=[by_name("Reconciles on every unit",
                             {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                             mappings({"yes": ("yes", "green"), "no": ("NO", "red"),
                                       "unknown": ("not checked", "text")}))],
          description="From key_inventory: PIN, MAC, card verification and key-encrypting keys held as AKBs.",
          no_value="no key inventory"),
]  # fmt: skip
y += 8
panels.append(table(
    "Stored keys that do not reconcile",
    [target(f"keycensus_hsm_working_key_reconciled{{{SRC}}} == 0", instant=True, table=True)], 0, y, h=7,
    hide=("Value",), sort=("Key", False),
    rename={"source": "Fleet", "key": "Key", "usage": "Usage", "hsm": "Unit", "status": "Result"},
    overrides=[by_name("Result", {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                       mappings({"rejected": ("rejected: does not open under this unit's MFK", "red"),
                                 "mismatch": ("mismatch: opens to other check digits", "orange")}))],
    description="Each AKB is checked on each unit with 7E. A unit that rejects every key is on the wrong MFK; a "
                "key that fails everywhere is wrong in the key database.",
    no_value="every stored key reconciles",
))  # fmt: skip
y += 7

# ------------------------------------------------------------------ certificates and keys
panels.append(row("Certificates and keys", y))
y += 1
panels += [
    table("Certificates: days to expiry",
          [target(f"sort((keycensus_certificate_expiry_timestamp_seconds{{{SRC}}} - time()) / 86400)", instant=True,
                  table=True)], 0, y, w=12, h=10, hide=("asset_id",), sort=("Days left", False),
          rename={"Value": "Days left", "name": "Certificate", "subject": "Subject", "source": "Source"},
          overrides=[by_name("Days left", {"id": "decimals", "value": 0},
                             *cell_color(thresholds(("red", None), ("orange", 0), ("yellow", 30), ("green", 90))))],
          description="Soonest first. Negative: already expired."),
    table("Keys: days since creation or rotation",
          [target(f"sort_desc(keycensus_key_age_days{{{SRC}}})", instant=True, table=True)], 12, y, w=12, h=10,
          hide=("asset_id",), sort=("Days", True),
          rename={"Value": "Days", "name": "Key", "algorithm": "Algorithm", "source": "Source"},
          overrides=[by_name("Days", {"id": "decimals", "value": 0},
                             *cell_color(thresholds(("green", None), ("yellow", 365), ("orange", 730),
                                                    ("red", 1095))))],
          description="Oldest first. Rotation periods come from the policy pack (rotation-overdue)."),
]  # fmt: skip
y += 10

# ------------------------------------------------------------------ applications and observed use
panels.append(row("Applications and observed use", y))
y += 1
panels += [
    table("Applications: linked keys and worst open finding",
          [target("keycensus_application_assets", instant=True, table=True, ref="A"),
           target("keycensus_application_worst_finding", instant=True, table=True, ref="B")],
          0, y, w=12, h=8, merge=True, sort=("Worst finding", True),
          rename={"Value #A": "Keys and certificates", "Value #B": "Worst finding", "application": "Application",
                  "owner": "Owner"},
          overrides=[by_name("Worst finding", {"id": "custom.cellOptions", "value": {"type": "color-background"}},
                             mappings({5: ("critical", "dark-red"), 4: ("high", "orange"), 3: ("medium", "yellow"),
                                       2: ("low", "blue"), 1: ("info", "text"), 0: ("none", "green")}))],
          description="From the applications (SBOMs) linked with `keycensus link`; see docs/LINKING.md.",
          no_value="no applications linked"),
    stat("Keys no application uses", "keycensus_assets_unlinked", 12, y, w=4, no_value="-",
         thr=thresholds(("green", None), ("orange", 1)),
         description="Keys and certificates no linked application declares. Each is either missing from an SBOM "
                     "or nobody's."),
    stat("Identities in several places", "keycensus_assets_in_several_places", 16, y, w=4, no_value="0",
         thr=thresholds(("green", None), ("yellow", 1)),
         description="One certificate or key pair seen in more than one place: a file, an endpoint, a vault."),
    stat("Keys with observed use", "keycensus_assets_usage_covered", 20, y, w=4, no_value="-",
         description="Keys an audit log covers (CloudTrail, Vault audit, cloud audit logs): their use is known, "
                     "not just their permissions. See docs/OBSERVED-USE.md."),
    stat("Covered keys never used", "keycensus_assets_not_used", 12, y + 4, w=4, no_value="-",
         thr=thresholds(("green", None), ("yellow", 1)),
         description="Keys an audit log covers with no successful call in the log's window: candidates to retire."),
    stat("Policy pack review overdue", "keycensus_policy_review_overdue", 16, y + 4, w=4, no_value="-",
         thr=thresholds(("green", None), ("red", 1)),
         description="1 when the policy pack the last scan used is past its review date."),
    stat("Failed scans", "keycensus_scan_failures_total", 20, y + 4, w=4,
         thr=thresholds(("green", None), ("red", 1)),
         description="Scans by `keycensus serve` that raised since it started."),
]  # fmt: skip

dashboard = {
    "uid": "keycensus", "title": "keycensus: crypto inventory", "tags": ["keycensus", "crypto", "pci", "pqc"],
    "timezone": "browser", "editable": True, "refresh": "1m", "schemaVersion": 39, "version": 3,
    "time": {"from": "now-24h", "to": "now"}, "panels": panels,
    "templating": {"list": [{
        "name": "source", "label": "Source", "type": "query", "datasource": DS,
        "query": {"query": "label_values(keycensus_source_up, source)", "refId": "source"},
        "definition": "label_values(keycensus_source_up, source)", "refresh": 2, "multi": True,
        "includeAll": True, "allValue": ".*", "current": {"text": "All", "value": "$__all"}, "sort": 1,
    }]},
}  # fmt: skip

if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(dashboard, indent=2) + "\n")
    print(f"wrote {OUT} ({len(panels)} panels)")
