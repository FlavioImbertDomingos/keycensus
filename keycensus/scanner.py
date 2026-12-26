"""Run every configured collector (in parallel), apply the policy, return an Inventory.

With a `baseline` (the previous scan's inventory.json), assets that were seen before and are missing now
because their source failed, or because the part of the source that holds them was not scanned, are
carried forward with `observed: false` and their old `last_observed`. Their findings stay open, marked
`verified: false`. A scan that could not look never makes a key disappear or a finding resolve.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from .analysis.policy import Policy, evaluate
from .collectors import CollectorError, build
from .config import Config
from .model import CryptoAsset, Inventory, SourceResult, utcnow

log = logging.getLogger(__name__)


def carry_forward(results: list[SourceResult], baseline: dict | None) -> int:
    """Put assets the baseline saw, and this scan could not have seen, back into their source. Returns how many."""
    if not baseline:
        return 0
    by_name = {r.name: r for r in results}
    base_time = baseline.get("generated_at")
    total = 0
    for a in baseline.get("assets") or []:
        src = by_name.get(a.get("source"))
        if src is None:
            continue  # the source left the config: the asset really is gone from the inventory
        if any(x.id == a.get("id") for x in src.assets) or not src.unverified(a):
            continue
        asset = CryptoAsset.from_dict(a)
        asset.observed = False
        if asset.last_observed is None and base_time:  # a baseline from before 0.12 has no last_observed
            asset.last_observed = datetime.fromisoformat(base_time.replace("Z", "+00:00"))
        asset.extra = {**asset.extra, "not_observed_because": src.why_unverified(a)}
        src.assets.append(asset)
        src.carried += 1
        total += 1
    return total


def collect(config: Config, policy: Policy | None = None, max_workers: int = 8) -> list[SourceResult]:
    """Run every configured collector, in config order, with each asset's last_observed set to now."""
    policy = policy or Policy.load(config.policy)
    collectors = []
    results: list[SourceResult] = []
    require_reason = bool(policy.rules.get("ignore-without-reason", {}).get("enabled", False))
    for src in config.sources:
        if src.type == "code" and require_reason:
            src.options.setdefault("require_ignore_reason", True)
        try:
            collectors.append(build(src))
        except (CollectorError, Exception) as exc:  # noqa: BLE001 - bad config for one source
            results.append(SourceResult(name=src.name, type=src.type, error=str(exc)))
            log.error("[%s] %s", src.name, exc)

    if collectors:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results += list(pool.map(lambda c: c.run(), collectors))

    # keep config order
    order = {s.name: i for i, s in enumerate(config.sources)}
    results.sort(key=lambda r: order.get(r.name, 999))
    now = utcnow()
    for r in results:
        for a in r.assets:
            a.last_observed = now
    return results


def scan(config: Config, policy: Policy | None = None, max_workers: int = 8, baseline: dict | None = None) -> Inventory:
    policy = policy or Policy.load(config.policy)
    return finish(config, policy, collect(config, policy, max_workers), baseline)


def finish(config: Config, policy: Policy, results: list[SourceResult], baseline: dict | None = None) -> Inventory:
    """Everything after collection: carry forward, policy, applications, CMDB and observed use."""
    now = utcnow()
    carried = carry_forward(results, baseline)
    if carried:
        log.warning("%d asset(s) carried forward from the previous scan: their sources failed or were partly "
                    "unreachable, so they were not observed and their findings stay open", carried)  # fmt: skip

    inv = Inventory(generated_at=now, sources=results, policy_name=policy.name)
    inv.findings = evaluate(inv.assets, policy, today=now.date())
    inv.policy_pack = policy.describe(now.date())
    unobserved = {a.id: a for a in inv.assets if not a.observed}
    for f in inv.findings:
        if f.asset_id in unobserved:
            f.verified = False
            seen = unobserved[f.asset_id].last_observed
            f.detail = f"[Not re-verified: not observed in this scan; last observed {seen:%Y-%m-%d}] {f.detail}"
    if config.applications:
        from .linking import apply as link_apply

        link_apply(inv, config.applications, policy, base_dir=config.base_dir, auto_match=config.auto_match)
    if config.cmdb:
        from .cmdb import CmdbError
        from .cmdb import apply as cmdb_apply
        from .linking import unlinked_findings

        try:
            inv.cmdb = cmdb_apply(inv, config.cmdb, base_dir=config.base_dir)
        except CmdbError as exc:  # a bad export must not cost the scan; the report says what happened
            log.error("%s", exc)
            inv.cmdb = {"file": str(config.cmdb.get("file")), "error": str(exc)}
        else:
            inv.findings = [f for f in inv.findings if f.rule_id != "unlinked-asset"] + unlinked_findings(inv, policy)
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            inv.findings.sort(key=lambda f: (order.get(f.severity, 9), f.source, f.asset_name))
    if config.usage_logs:
        from .usage import UsageError
        from .usage import apply as usage_apply

        try:
            usage_apply(inv, config.usage_logs, policy, base_dir=config.base_dir,
                        window_days=config.usage_window_days)  # fmt: skip
        except UsageError as exc:  # a missing log must not cost the scan; the report says what happened
            log.error("observed use: %s", exc)
            inv.usage = {"window_days": config.usage_window_days, "logs": [], "error": str(exc)}
    return inv
