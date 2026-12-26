"""Prometheus metrics for `keycensus serve`.

Cardinality note: per-asset series (age, expiry) carry the asset name. That's
fine for hundreds of keys; for tens of thousands, set `per_asset_metrics: false`
in the serve config and rely on the aggregate counters.
"""

from __future__ import annotations

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, InfoMetricFamily

from .. import __version__
from ..analysis import strength
from ..model import KIND_CERTIFICATE, KIND_KEY, SEVERITIES, Inventory

NS = "keycensus"


class InventoryCollector:
    """Wraps the latest Inventory; `serve` swaps it after every rescan."""

    def __init__(self, per_asset: bool = True):
        self.inventory: Inventory | None = None
        self.per_asset = per_asset
        self.scan_count = 0
        self.scan_errors = 0
        self.last_duration = 0.0
        # Change accounting. `serve` diffs each rescan against the previous one
        # and calls record_changes(); everything below is what makes "the estate
        # got worse since the last scan" alertable rather than merely visible.
        self.change_totals: dict[tuple[str, str, str], int] = {}  # (kind, urgency, source) -> count
        self.last_changes: dict[tuple[str, str], int] = {}  # (kind, urgency) -> count in the last diff
        self.last_change_ts: float = 0.0
        self.diffs_computed = 0
        self.agent_reports = None  # the agent server sets this: () -> {agent: last report time or None}

    def record_changes(self, changes) -> None:
        """Accumulate a scan's classified changes. Counters only ever go up, so
        `increase(keycensus_change_total[1h])` is the query an alert wants."""
        self.diffs_computed += 1
        self.last_changes = {}
        for c in changes:
            key = (c.kind, c.urgency, c.source or "")
            self.change_totals[key] = self.change_totals.get(key, 0) + 1
            lk = (c.kind, c.urgency)
            self.last_changes[lk] = self.last_changes.get(lk, 0) + 1
        if changes:
            import time as _time  # noqa: PLC0415

            self.last_change_ts = _time.time()

    def _payment_hsms(self, inv: Inventory):
        """Atalla units and the AKB inventory: one series per unit, and per key and unit when per-asset metrics
        are on. Check digits are labels: they are meant to be shared (ceremony forms, key exchange letters) and
        they are what lets a query find the unit whose MFK differs from the rest."""
        units = [a for a in inv.assets if a.source_type == "atalla" and a.native_id.endswith(":mfk")]
        pending = {(a.source, (a.extra or {}).get("hsm")): (a.extra or {}).get("check_digits")
                   for a in inv.assets if a.source_type == "atalla" and a.native_id.endswith(":pmfk")}  # fmt: skip
        keys = [a for a in inv.assets if a.source_type == "atalla" and a.native_id.startswith("akb:")]
        if not units and not keys:
            return
        lab = ["source", "hsm"]
        info = GaugeMetricFamily(f"{NS}_hsm_mfk_info", "Payment HSM unit: identity and MFK check digits (value 1)",
                                 labels=[*lab, "serial", "product", "software", "check_digits",
                                         "pending_check_digits"])  # fmt: skip
        fleet = GaugeMetricFamily(f"{NS}_hsm_mfk_matches_fleet", "1 if the unit's MFK matches every other unit "
                                  "of its source, 0 if not", labels=lab)  # fmt: skip
        ceremony = GaugeMetricFamily(f"{NS}_hsm_mfk_matches_ceremony", "1 if the MFK matches the ceremony record "
                                     "(expect_mfk_check), 0 if not; absent without a record", labels=lab)  # fmt: skip
        pend = GaugeMetricFamily(f"{NS}_hsm_pending_mfk_loaded", "1 if a pending MFK is loaded", labels=lab)
        selftest = GaugeMetricFamily(f"{NS}_hsm_self_test_ok", "1 if 9A CRYPTO answered PASS, 0 if not; absent "
                                     "when the unit did not answer it", labels=lab)  # fmt: skip
        for a in units:
            ex = a.extra or {}
            hsm = str(ex.get("hsm") or a.name)
            pcd = pending.get((a.source, ex.get("hsm"))) or ""
            ident = [str(ex.get(k) or "") for k in ("serial", "product", "software", "check_digits")]
            info.add_metric([a.source, hsm, *ident, str(pcd)], 1.0)
            fleet.add_metric([a.source, hsm], 0.0 if ex.get("fleet_mismatch") else 1.0)
            if ex.get("matches_ceremony") is not None:
                ceremony.add_metric([a.source, hsm], 1.0 if ex["matches_ceremony"] else 0.0)
            pend.add_metric([a.source, hsm], 1.0 if pcd else 0.0)
            if ex.get("self_test"):
                selftest.add_metric([a.source, hsm], 1.0 if str(ex["self_test"]).upper() == "PASS" else 0.0)
        yield from (info, fleet, ceremony, pend, selftest)

        by_usage = GaugeMetricFamily(f"{NS}_hsm_working_keys", "Stored keys (AKBs) in the key inventory, by usage "
                                     "and whether they reconcile on every unit",
                                     labels=["source", "usage", "reconciled"])  # fmt: skip
        counts: dict[tuple[str, str, str], int] = {}
        for a in keys:
            ex = a.extra or {}
            state = "unknown" if "not_reconciled" not in ex else ("no" if ex["not_reconciled"] else "yes")
            k = (a.source, str(ex.get("usage") or "unknown"), state)
            counts[k] = counts.get(k, 0) + 1
        for k, n in sorted(counts.items()):
            by_usage.add_metric(list(k), float(n))
        yield by_usage
        if not self.per_asset:
            return
        rec = GaugeMetricFamily(f"{NS}_hsm_working_key_reconciled", "1 if the stored key gave its recorded check "
                                "digits on the unit (7E), 0 if not",
                                labels=["source", "key", "usage", "hsm", "status"])  # fmt: skip
        for a in keys:
            ex = a.extra or {}
            for hsm, r in sorted((ex.get("reconcile") or {}).items()):
                rec.add_metric([a.source, a.name, str(ex.get("usage") or ""), hsm, r["status"]],
                               1.0 if r["status"] == "ok" else 0.0)  # fmt: skip
        yield rec

    def describe(self):
        return []

    def collect(self):
        info = InfoMetricFamily(f"{NS}_build", "keycensus build info")
        info.add_metric([], {"version": __version__})
        yield info
        if self.agent_reports is not None:
            from datetime import datetime  # noqa: PLC0415

            g = GaugeMetricFamily(
                f"{NS}_agent_last_report_timestamp_seconds",
                "When each agent's newest accepted result was sent (0: never)",
                labels=["agent"],
            )
            for agent, when in sorted(self.agent_reports().items()):
                ts = datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp() if when else 0.0
                g.add_metric([agent], ts)
            yield g
        pack = (self.inventory.policy_pack if self.inventory else None) or {}
        if pack:
            pinfo = InfoMetricFamily(f"{NS}_policy", "The policy pack the last scan used")
            pinfo.add_metric([], {"name": str(pack.get("name")), "version": str(pack.get("version") or ""),
                                  "digest": str(pack.get("digest", ""))[:12]})  # fmt: skip
            yield pinfo
            overdue = GaugeMetricFamily(f"{NS}_policy_review_overdue", "1 when the policy pack is past its review date")
            overdue.add_metric([], 1.0 if pack.get("review_overdue") else 0.0)
            yield overdue

        scans = CounterMetricFamily(f"{NS}_scans", "Completed scans")
        scans.add_metric([], float(self.scan_count))
        yield scans
        errs = CounterMetricFamily(f"{NS}_scan_failures", "Scans that raised")
        errs.add_metric([], float(self.scan_errors))
        yield errs
        dur = GaugeMetricFamily(f"{NS}_scan_duration_seconds", "Duration of the last scan")
        dur.add_metric([], self.last_duration)
        yield dur

        # ---- change accounting ------------------------------------------------
        # These are the series that make CHANGE alertable. Everything else in this
        # exporter describes the estate's current state, which cannot answer
        # "a key became exportable an hour ago".
        diffs = CounterMetricFamily(f"{NS}_diffs", "Scans compared against the previous scan")
        diffs.add_metric([], float(self.diffs_computed))
        yield diffs

        changes = CounterMetricFamily(
            f"{NS}_change",
            "Classified changes since the exporter started, by kind and urgency "
            "(page = look now, digest = review weekly, ignore = good news or noise)",
            labels=["kind", "urgency", "source"],
        )
        for (kind, urgency, source), n in sorted(self.change_totals.items()):
            changes.add_metric([kind, urgency, source], float(n))
        yield changes

        last = GaugeMetricFamily(
            f"{NS}_changes_last_scan", "Changes seen in the most recent diff", labels=["kind", "urgency"]
        )
        for (kind, urgency), n in sorted(self.last_changes.items()):
            last.add_metric([kind, urgency], float(n))
        yield last

        last_ts = GaugeMetricFamily(
            f"{NS}_last_change_timestamp_seconds", "Unix time of the last scan that saw any change"
        )
        last_ts.add_metric([], self.last_change_ts)
        yield last_ts

        inv = self.inventory
        if inv is None:
            return
        ts = GaugeMetricFamily(f"{NS}_last_scan_timestamp_seconds", "Unix time of the last scan")
        ts.add_metric([], inv.generated_at.timestamp())
        yield ts

        src_up = GaugeMetricFamily(f"{NS}_source_up", "1 if the source scanned OK", labels=["source", "type"])
        src_assets = GaugeMetricFamily(f"{NS}_source_assets", "Assets per source", labels=["source", "type"])
        src_dur = GaugeMetricFamily(f"{NS}_source_duration_seconds", "Scan time per source", labels=["source", "type"])
        for s in inv.sources:
            src_up.add_metric([s.name, s.type], 0.0 if s.error else 1.0)
            src_assets.add_metric([s.name, s.type], float(len(s.assets)))
            src_dur.add_metric([s.name, s.type], s.duration_seconds)
        yield src_up
        yield src_assets
        yield src_dur

        # complete=2, partial=1, failed=0: alert on `< 2` to catch both an outage and lost coverage
        src_complete = GaugeMetricFamily(f"{NS}_source_complete",
                                         "2 complete, 1 partial (part of the scope not scanned), 0 failed",
                                         labels=["source", "type"])  # fmt: skip
        cov = GaugeMetricFamily(f"{NS}_source_coverage", "Items per scope: expected (-1 if unknown), scanned, "
                                "denied, unavailable, error", labels=["source", "scope", "state"])  # fmt: skip
        unobserved = GaugeMetricFamily(f"{NS}_source_assets_not_observed",
                                       "Assets carried forward from the last scan because they could not be observed",
                                       labels=["source"])  # fmt: skip
        for s in inv.sources:
            src_complete.add_metric([s.name, s.type], {"complete": 2.0, "partial": 1.0}.get(s.status, 0.0))
            unobserved.add_metric([s.name], float(s.carried))
            for scope, sc in s.coverage.scopes.items():
                d = sc.to_dict()
                cov.add_metric([s.name, scope, "expected"], float(-1 if sc.expected is None else sc.expected))
                cov.add_metric([s.name, scope, "scanned"], float(sc.scanned))
                for state in ("denied", "unavailable", "error"):
                    cov.add_metric([s.name, scope, state], float(d.get(state, 0)))
        yield src_complete
        yield cov
        yield unobserved

        if inv.applications:
            from ..linking import impact

            app_assets = GaugeMetricFamily(f"{NS}_application_assets", "Crypto assets linked to the application",
                                           labels=["application", "owner"])  # fmt: skip
            app_worst = GaugeMetricFamily(
                f"{NS}_application_worst_finding",
                "Worst open finding on any asset the application uses (0 none, 1 info .. 5 critical)",
                labels=["application", "owner"],
            )
            rank = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
            for row in impact(inv):
                labels = [row["name"], row["owner"] or ""]
                app_assets.add_metric(labels, float(row["assets"]))
                app_worst.add_metric(labels, float(rank.get(row["worst_severity"] or "", 0)))
            yield app_assets
            yield app_worst
            unlinked = GaugeMetricFamily(f"{NS}_assets_unlinked", "Keys/certs no declared application uses")
            unlinked.add_metric([], float(inv.summary().get("assets_unlinked") or 0))
            yield unlinked

        summ = inv.summary()
        if inv.usage:
            for name, doc in (
                ("assets_usage_covered", "Keys an audit log covers (observed use is known)"),
                ("assets_not_used", "Keys an audit log covers with no successful call in its window"),
            ):
                g = GaugeMetricFamily(f"{NS}_{name}", doc)
                g.add_metric([], float(summ[name] or 0))
                yield g
            calls = GaugeMetricFamily(f"{NS}_audit_log_calls", "Cryptographic calls read from an audit log",
                                      labels=["log", "matched"])  # fmt: skip
            for lg in inv.usage.get("logs") or []:
                calls.add_metric([lg["type"], "true"], float(lg["matched"]))
                calls.add_metric([lg["type"], "false"], float(lg["events"] - lg["matched"]))
            yield calls
        distinct = GaugeMetricFamily(f"{NS}_assets_distinct", "Distinct certificates and keys (one per identity)")
        distinct.add_metric([], float(summ["assets_distinct"]))
        yield distinct
        multi = GaugeMetricFamily(f"{NS}_assets_in_several_places", "Identities seen in more than one place")
        multi.add_metric([], float(summ["assets_in_several_places"]))
        yield multi

        assets = GaugeMetricFamily(
            f"{NS}_assets", "Asset records by source, kind, algorithm and quantum class",
            labels=["source", "kind", "algorithm", "quantum_class"],
        )  # fmt: skip
        counts: dict[tuple, int] = {}
        for a in inv.assets:
            q = strength.assess(a).quantum_class
            k = (a.source, a.kind, a.display_algorithm, q)
            counts[k] = counts.get(k, 0) + 1
        for k, n in counts.items():
            assets.add_metric(list(k), float(n))
        yield assets

        ex = inv.executive()
        ratio = GaugeMetricFamily(f"{NS}_quantum_vulnerable_ratio",
                                  "Share of keys and certificates, CA certificates apart, that are "
                                  "quantum-vulnerable (0..1)")  # fmt: skip
        ratio.add_metric([], ex["quantum_vulnerable_percent"] / 100.0)
        yield ratio
        due = GaugeMetricFamily(
            f"{NS}_pqc_milestone_assets",
            "Keys, certificates (kind=asset) and endpoints (kind=endpoint) that must move before a PQC date",
            labels=["milestone", "date", "kind"],
        )
        left = GaugeMetricFamily(f"{NS}_pqc_milestone_days_left", "Days until the PQC date (negative: passed)",
                                 labels=["milestone", "date"])  # fmt: skip
        for m in ex["milestones"]:
            due.add_metric([m["id"], m["date"], "asset"], float(m["assets"]))
            due.add_metric([m["id"], m["date"], "endpoint"], float(m["endpoints"]))
            left.add_metric([m["id"], m["date"]], float(m["days_left"]))
        yield due
        yield left

        findings = GaugeMetricFamily(
            f"{NS}_findings",
            "Open findings by severity, rule and source",
            labels=["severity", "rule", "source"],
        )
        fcounts: dict[tuple, int] = {}
        for f in inv.findings:
            k = (f.severity, f.rule_id, f.source)
            fcounts[k] = fcounts.get(k, 0) + 1
        for k, n in fcounts.items():
            findings.add_metric(list(k), float(n))
        yield findings

        by_sev = GaugeMetricFamily(f"{NS}_findings_by_severity", "Open findings by severity", labels=["severity"])
        sev_counts = {s: 0 for s in SEVERITIES}
        for f in inv.findings:
            sev_counts[f.severity] += 1
        for s, n in sev_counts.items():
            by_sev.add_metric([s], float(n))
        yield by_sev

        yield from self._payment_hsms(inv)

        if not self.per_asset:
            return
        age = GaugeMetricFamily(
            f"{NS}_key_age_days", "Days since key creation or last rotation",
            labels=["source", "name", "algorithm", "asset_id"],
        )  # fmt: skip
        exp = GaugeMetricFamily(
            f"{NS}_certificate_expiry_timestamp_seconds", "Unix time the certificate expires",
            labels=["source", "name", "subject", "asset_id"],
        )  # fmt: skip
        for a in inv.assets:
            if a.kind == KIND_KEY and a.days_since_rotation is not None:
                age.add_metric([a.source, a.name, a.display_algorithm, a.id], a.days_since_rotation)
            if a.kind == KIND_CERTIFICATE and a.expires:
                exp.add_metric([a.source, a.name, a.subject or "", a.id], a.expires.timestamp())
        yield age
        yield exp
