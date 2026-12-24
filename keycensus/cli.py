"""Command line: scan | doctor | link | diff | changes | notify | upload | serve | rules | collectors | controls |
validate | keygen | verify | audit."""

from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path

import click

from . import __version__
from .analysis.controls import CONTROLS
from .analysis.policy import Policy, rule_catalogue
from .collectors import DESCRIPTIONS, REGISTRY
from .config import ConfigError, load
from .exporters import FORMATS, render_format
from .model import SEVERITIES

SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def _setup_logging(verbose: bool):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


@click.group()
@click.version_option(__version__, prog_name="keycensus")
def main():
    """keycensus — a census of every cryptographic key, certificate and protocol you own."""


def _check_rule_patterns(patterns, policy) -> None:
    """Refuse a rule id or pattern that matches no rule, so a typo cannot make a gate that always passes."""
    from .review import match_rules

    known = set(policy.rules) | set(Policy.load(None).rules)
    bad = match_rules(patterns, known)
    if bad:
        raise click.ClickException(f"--fail-on-new-rule: no rule matches {', '.join(bad)}; see `keycensus rules`")


@main.command()
@click.option(
    "-c",
    "--config",
    "config_path",
    required=True,
    type=click.Path(exists=True),
    help="Sources YAML.",
)
@click.option("-o", "--output-dir", default="./out", show_default=True, help="Where to write the reports.")
@click.option("-f", "--format", "formats", multiple=True, default=("json", "cbom", "csv", "html"),
              type=click.Choice(sorted(FORMATS)), show_default=True, help="Repeatable.")  # fmt: skip
@click.option("-p", "--policy", "policy_path", default=None, help="Policy YAML (default: built-in).")
@click.option("--fail-on", default=None, type=click.Choice(SEVERITIES),
              help="Exit 1 if any finding is at least this severe (for CI).")  # fmt: skip
@click.option("--baseline", "baseline_path", default=None, type=click.Path(exists=True),
              help="Previous inventory.json: also write diff.json + diff.md and print what changed.")  # fmt: skip
@click.option("--fail-on-new", default=None, type=click.Choice(SEVERITIES),
              help="With --baseline: exit 3 if a NEW finding is at least this severe.")  # fmt: skip
@click.option("--fail-on-new-rule", "fail_on_new_rule", multiple=True, metavar="RULE",
              help="With --baseline: exit 3 if the scan adds a finding of this rule (an id or a pattern such as "
                   "'quantum-*'), whatever its severity. Repeatable.")  # fmt: skip
@click.option("--fail-on-quantum-increase", is_flag=True,
              help="With --baseline: exit 3 if there are more quantum-vulnerable crypto calls in code (outside tests) "
                   "than in the baseline.")  # fmt: skip
@click.option("--fail-on-page", is_flag=True,
              help="With --baseline: exit 5 on any page-worthy change (see `keycensus changes --kinds`).")  # fmt: skip
@click.option("--carry-forward/--no-carry-forward", default=True, show_default=True,
              help="With --baseline: keep assets a failed or partial source could not observe, marked not "
                   "observed, so their findings stay open.")  # fmt: skip
@click.option("--cbom-version", type=click.Choice(["1.6", "1.7"]), default=None,
              help="CycloneDX version of cbom.json. Default: cbom.version in the config, else 1.6.")  # fmt: skip
@click.option("--require-complete", is_flag=True,
              help="Exit 6 unless every source scanned its whole scope (no failed or partial source).")  # fmt: skip
@click.option("--notify/--no-notify", default=None,
              help="With --baseline: POST the classified changes to the configured webhook. "
                   "Defaults to on when the config has a notifications block.")  # fmt: skip
@click.option("--notify-dry-run", is_flag=True, help="Print the webhook payload instead of sending it.")
@click.option("--offline", is_flag=True,
              help="Air-gapped scan: only local sources (files, code, exports); refuse every network connection "
                   "and DNS lookup. See docs/OFFLINE.md.")  # fmt: skip
@click.option("--redact-paths", is_flag=True,
              help="Replace file paths in every output with stable path:<hash> surrogates (KEYCENSUS_REDACT_KEY "
                   "makes them an HMAC).")  # fmt: skip
@click.option("--redact-map", default=None, type=click.Path(dir_okay=False),
              help="With --redact-paths: write the surrogate-to-path table here, not in the output.")  # fmt: skip
@click.option("-v", "--verbose", is_flag=True)
def scan(
    config_path,
    output_dir,
    formats,
    policy_path,
    fail_on,
    baseline_path,
    fail_on_new,
    fail_on_new_rule,
    fail_on_quantum_increase,
    fail_on_page,
    carry_forward,
    cbom_version,
    require_complete,
    notify,
    notify_dry_run,
    offline,
    redact_paths,
    redact_map,
    verbose,
):
    """Collect from every source, apply the policy, write reports."""
    _setup_logging(verbose)
    from .audit import AuditLog, file_hashes, policy_sha256
    from .scanner import scan as run_scan

    try:
        config = load(config_path)
        policy = Policy.load(policy_path or config.policy)
        audit = AuditLog.from_config(config.audit)
        signing_key = _signing_key(config)
    except (ConfigError, FileNotFoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if redact_map and not redact_paths:
        raise click.ClickException("--redact-map needs --redact-paths")
    if fail_on_new_rule:
        _check_rule_patterns(fail_on_new_rule, policy)
    if (fail_on_new_rule or fail_on_quantum_increase) and not baseline_path:
        raise click.ClickException("--fail-on-new-rule and --fail-on-quantum-increase need --baseline")
    if offline:
        from .offline import problems

        probs = problems(config)
        if notify:
            probs.append("--notify sends to a webhook; it cannot run offline")
        if probs:
            raise click.ClickException("cannot scan offline:\n  " + "\n  ".join(probs))
        notify = False

    baseline = None
    if baseline_path:
        from .diff import load_inventory_dict

        try:
            baseline = load_inventory_dict(baseline_path)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

    started = time.perf_counter()
    if audit:
        audit.scan_started(config, policy_sha256(policy_path or config.policy), policy.ref)
    if offline:
        from .offline import Guard

        with Guard() as guard:
            inv = run_scan(config, policy, baseline=baseline if carry_forward else None)
    else:
        inv = run_scan(config, policy, baseline=baseline if carry_forward else None)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for fmt in formats:
        _, filename = FORMATS[fmt]
        (out / filename).write_text(render_format(fmt, inv, cbom_version or config.cbom_version), encoding="utf-8")
        written.append(filename)
        click.echo(f"wrote {out / filename}", err=True)

    s = inv.summary()
    click.echo("")
    click.echo(f"assets:   {s['assets']}  ({', '.join(f'{k}={v}' for k, v in s['assets_by_kind'].items())})")
    if inv.applications:
        click.echo(
            f"apps:     {s['applications']} linked to {s['assets_linked']} assets, {s['assets_unlinked']} unlinked"
        )
    complete = sum(1 for x in inv.sources if x.status == "complete")
    click.echo(f"sources:  {complete}/{s['sources']} complete, {s['sources_partial']} partial, "
               f"{s['sources_failed']} failed")  # fmt: skip
    for src in inv.sources:
        status = f"FAILED {src.error}" if src.error else f"{len(src.assets) - src.carried} assets"
        if src.status == "partial":
            status = f"PARTIAL {status}: {src.coverage.describe()}"
        if src.carried:
            status += f"; {src.carried} carried forward, not observed"
        if src.coverage.optional_denied:
            status += f" (optional permissions denied: {', '.join(sorted(src.coverage.optional_denied))})"
        click.echo(f"  - {src.name} ({src.type}): {status}")
    if s["findings_unverified"]:
        click.echo(f"unverified: {s['findings_unverified']} finding(s) on {s['assets_unobserved']} asset(s) that "
                   "could not be checked this scan; they stay open")  # fmt: skip
    click.echo("findings: " + ", ".join(f"{k}={v}" for k, v in s["findings_by_severity"].items()))
    from .analysis.fix_owner import counts as fix_counts

    fc = fix_counts(inv.findings)
    if sum(fc.values()) - fc["you"]:
        click.echo(f"fix:      {fc['you']} yours; for others: {fc['public-ca']} public CA, "
                   f"{fc['os-vendor']} OS vendor, {fc['product-vendor']} product vendor")  # fmt: skip
    pack = inv.policy_pack or {}
    click.echo(f"policy: {pack.get('ref', inv.policy_name)}")
    if inv.cmdb:
        if inv.cmdb.get("error"):
            click.echo(f"cmdb:     {inv.cmdb['error']}")
        else:
            click.echo(
                f"cmdb:     {inv.cmdb['rows']} applications; {inv.cmdb['matched']} assets matched, "
                f"{inv.cmdb['ambiguous']} ambiguous (not picked), {inv.cmdb['unmatched']} unmatched"
            )
    from .analysis.pci_scope import compute as pci_compute

    pci = pci_compute({"assets": [a.to_dict() for a in inv.assets],
                       "applications": [x.to_dict() for x in inv.applications],
                       "findings": [f.to_dict() for f in inv.findings]})  # fmt: skip
    if pci:
        gap = (f"; {pci['untagged_endpoints']} endpoint(s) not tagged in or out, so the scope is not complete"
               if pci["untagged_endpoints"] else "; every endpoint is tagged")  # fmt: skip
        click.echo(
            f"pci:      {pci['in_scope']} assets in PCI scope ({len(pci['keys_and_certificates'])} keys and "
            f"certificates, {len(pci['protocols_and_algorithms'])} protocols and algorithms){gap}"
        )
    if pack.get("review_overdue"):
        click.echo(f"warning: the policy pack was due for review on {pack.get('review_by')}", err=True)
    ex = inv.executive()
    click.echo("")
    for b in ex["brief"]:
        click.echo(f"{b['title']}{'.' if b['id'] == 'now' else ':'} {b['text']}")
    click.echo("")
    click.echo(f"quantum:  {ex['headline']}")
    for m in ex["milestones"]:
        when = "now       " if m["id"] == "now" else m["date"]
        eps = f", {m['endpoints']} endpoints" if m["endpoints"] else ""
        ca = f" ({m['ca_certificates']} CA)" if m["ca_certificates"] else ""
        click.echo(f"  {when}  {m['assets']:5} keys/certs{ca}{eps}  {m['title']}")
    if inv.findings:
        click.echo("")
        for f in inv.findings[:15]:
            click.echo(f"  [{f.severity:8}] {f.asset_name} — {f.title}")
        if len(inv.findings) > 15:
            click.echo(f"  … {len(inv.findings) - 15} more in the report")

    rc = 0
    if baseline_path:
        import json as _json

        from . import review
        from .changes import PAGE, classify, summarize
        from .changes import render_text as render_changes
        from .diff import diff_inventories, render_json, render_markdown, render_text

        d = diff_inventories(baseline, inv)
        classified = classify(d, config.change_urgency)
        (out / "diff.json").write_text(render_json(d), encoding="utf-8")
        (out / "diff.md").write_text(render_markdown(d), encoding="utf-8")
        after_dict = inv.to_dict()
        (out / "review.md").write_text(
            review.render(baseline, after_dict, d, fail_on_new_rule, fail_on_quantum_increase), encoding="utf-8"
        )
        (out / "changes.json").write_text(
            _json.dumps({"summary": summarize(classified), "changes": [c.to_dict() for c in classified]},
                        indent=2, default=str) + "\n",
            encoding="utf-8",
        )  # fmt: skip
        written += ["diff.json", "diff.md", "changes.json", "review.md"]
        click.echo(f"wrote {out / 'diff.json'}, diff.md, changes.json and review.md", err=True)
        click.echo("")
        click.echo(render_text(d).rstrip())
        if classified:
            click.echo("")
            click.echo("by urgency (what would page vs what waits for the weekly digest):")
            click.echo(render_changes(classified).rstrip())

        if notify_dry_run or (notify if notify is not None else config.notifications is not None):
            _notify(config, classified, dry_run=notify_dry_run, context={"source": "scan"}, audit=audit)

        worst_new = d.worst_new_severity()
        if fail_on_new and worst_new and SEV_RANK[worst_new] <= SEV_RANK[fail_on_new]:
            click.echo(f"\nfailing: NEW findings at or above '{fail_on_new}' since the baseline", err=True)
            rc = 3
        hit = review.gated(d, fail_on_new_rule)
        if hit:
            rules = ", ".join(sorted({f["rule_id"] for f in hit}))
            click.echo(f"\nfailing: {len(hit)} new finding(s) of {rules} since the baseline", err=True)
            rc = 3
        more = review.quantum_increase(baseline, after_dict) if fail_on_quantum_increase else 0
        if more > 0:
            click.echo(f"\nfailing: {more} more quantum-vulnerable crypto call(s) in code than the baseline", err=True)
            rc = 3
        if fail_on_page and any(c.urgency == PAGE for c in classified):
            n = sum(1 for c in classified if c.urgency == PAGE)
            click.echo(f"\nfailing: {n} page-worthy change(s) since the baseline", err=True)
            rc = rc or 5

    if offline:
        if guard.refused:
            click.echo(f"offline: refused {len(guard.refused)} network attempt(s): {'; '.join(guard.refused[:5])}",
                       err=True)  # fmt: skip
        else:
            click.echo("offline: no network connection or DNS lookup was attempted", err=True)
    if redact_paths:
        from .redact import apply as redact_apply
        from .redact import collect_paths, key_from_env, table

        mapping = table(collect_paths(inv, config), key_from_env())
        n = redact_apply(out, written, mapping)
        click.echo(f"redacted {len(mapping)} path(s), {n} occurrence(s), in {len(written)} file(s)", err=True)
        if redact_map:
            import json as _json

            Path(redact_map).write_text(
                _json.dumps({v: k for k, v in sorted(mapping.items())}, indent=2) + "\n", encoding="utf-8"
            )
            os.chmod(redact_map, 0o600)
    meta = _manifest_meta(config, policy_path, inv)
    if offline:
        meta["offline"] = True
    if redact_paths:
        meta["paths_redacted"] = True
    if signing_key is not None:
        from .signing import sign_dir

        try:
            signed = sign_dir(out, written, signing_key, meta,
                              (config.signing or {}).get("timestamp"))  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - a required timestamp that failed
            if audit:
                audit.write("scan.signing_failed", error=str(exc))
            raise click.ClickException(str(exc)) from exc
        algs = " + ".join({"ed25519": "Ed25519", "ml-dsa-65": "ML-DSA-65"}[k] for k in signed["keys"])
        click.echo(f"signed {out / 'manifest.json'} ({signed['files']} files, {algs}, key {signed['key']})",
                   err=True)  # fmt: skip
        ts = signed.get("timestamp") or {}
        if ts.get("gen_time"):
            click.echo(f"timestamped by {ts['url']}: {ts['gen_time']}", err=True)
        elif ts.get("error"):
            click.echo(f"warning: no trusted timestamp ({ts['error']})", err=True)
        if audit:
            audit.write("scan.signed", **signed)
    if audit:
        audit.scan_finished(inv, time.perf_counter() - started, file_hashes({n: out / n for n in written}))

    if fail_on:
        worst = min((SEV_RANK[f.severity] for f in inv.findings), default=99)
        if worst <= SEV_RANK[fail_on]:
            click.echo(f"\nfailing: findings at or above '{fail_on}' present", err=True)
            rc = rc or 1
    if s["sources_failed"]:
        rc = rc or 2
    if require_complete and inv.status != "complete":
        gaps = [f"{x.name} ({x.status})" for x in inv.sources if x.status != "complete"]
        click.echo(f"\nfailing: scan is not complete: {', '.join(gaps)}", err=True)
        rc = rc or 6
    if rc:
        sys.exit(rc)


@main.command()
@click.option("-c", "--config", "config_path", required=True, type=click.Path(exists=True))
@click.option("-p", "--policy", "policy_path", default=None)
@click.option("--port", default=None, type=int, help="Default: serve.port, else 9742.")
@click.option("--listen", default=None, help="Default: serve.listen, else $KEYCENSUS_LISTEN, else 127.0.0.1.")
@click.option("--tls-cert", default=None, type=click.Path(exists=True), help="Serve HTTPS (with --tls-key).")
@click.option("--tls-key", default=None, type=click.Path(exists=True))
@click.option("--insecure-no-auth", is_flag=True,
              help="Serve the report and CBOM without a token on a non-loopback address. Only behind a proxy "
                   "that does its own authentication.")  # fmt: skip
@click.option("--interval", default="15m", show_default=True, help="Rescan interval, e.g. 30s, 15m, 6h.")
@click.option("--no-per-asset-metrics", is_flag=True, help="Only aggregate metrics (huge fleets).")
@click.option("-v", "--verbose", is_flag=True)
def serve(config_path, policy_path, port, listen, tls_cert, tls_key, insecure_no_auth, interval,
          no_per_asset_metrics, verbose):  # fmt: skip
    """Rescan periodically; serve /metrics, and /report.html, /cbom.json, /inventory.json behind a token."""
    _setup_logging(verbose)
    from .serve import ServeSettings
    from .serve import serve as run_serve

    try:
        config = load(config_path)
        policy = Policy.load(policy_path or config.policy)
        settings = ServeSettings.from_config(config.serve, listen=listen, port=port, tls_cert=tls_cert,
                                             tls_key=tls_key, insecure_no_auth=insecure_no_auth)  # fmt: skip
        signing_key = _signing_key(config)
    except (ConfigError, FileNotFoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    run_serve(config, policy, settings, _seconds(interval), not no_per_asset_metrics, policy_path, signing_key)


@main.command()
@click.option("-p", "--policy", "policy_ref", default="default", help="A built-in pack name or a YAML file.")
def rules(policy_ref):
    """List policy rules with their severity in a pack (default: the built-in default)."""
    try:
        pol = Policy.load(policy_ref)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"{'rule':32} {'severity':9} enabled")
    for r in rule_catalogue(pol):
        click.echo(f"{r['rule']:32} {r['severity']:9} {r['enabled']}")


@main.command()
@click.option("-o", "--output", "output_path", default="keycensus.yml", show_default=True,
              help="Where to write the config.")  # fmt: skip
@click.option("-s", "--source", "source_types", multiple=True, metavar="TYPE",
              help="Source type to set up (repeatable); skips the question. See `keycensus collectors`.")  # fmt: skip
@click.option("-y", "--yes", "assume_yes", is_flag=True,
              help="Take every default without asking; fails if a required setting has none.")  # fmt: skip
@click.option("--force", is_flag=True, help="Overwrite an existing config.")
@click.option("--scan/--no-scan", "run_first_scan", default=True, show_default=True,
              help="Run the first scan once the config is written.")  # fmt: skip
@click.option("--out-dir", default="./out", show_default=True, help="Where the first scan writes its reports.")
@click.pass_context
def init(ctx, output_path, source_types, assume_yes, force, run_first_scan, out_dir):  # noqa: C901, PLR0912
    """Set up keycensus: pick sources, write the config, test each source, run the first scan."""
    from . import init as setup
    from .doctor import diagnose, render_text, run_sources

    out = Path(output_path)
    if out.exists() and not force:
        if assume_yes or not click.confirm(f"{out} exists. Overwrite it?", default=False):
            raise click.ClickException(f"{out} exists; pass --force to overwrite it")

    hints = setup.detect()
    if not source_types:
        click.echo("keycensus can read these sources:\n")
        for t, desc in DESCRIPTIONS.items():
            if t in setup.ALIASES:
                continue
            mark = f"  <- {hints[t]}" if t in hints else ""
            click.echo(f"  {t:15} {desc}{mark}")
        default = ",".join(hints) or "pem"
        raw = default if assume_yes else click.prompt("\nWhich ones (comma separated)", default=default)
        source_types = tuple(x.strip() for x in raw.split(",") if x.strip())
    types = [setup.ALIASES.get(t, t) for t in source_types]
    unknown = [t for t in types if t not in setup.QUESTIONS]
    if unknown:
        raise click.ClickException(f"unknown source type {', '.join(unknown)}; known: "
                                   f"{', '.join(sorted(setup.QUESTIONS))}")  # fmt: skip

    blocks, names = [], set()
    for t in types:
        st = setup.QUESTIONS[t]
        click.echo(f"\n{t}: {DESCRIPTIONS[t]}")
        name = st.name if st.name not in names else f"{st.name}-{len(names) + 1}"
        if not assume_yes:
            name = click.prompt("  source name", default=name)
        names.add(name)
        answers = {}
        for q in st.questions:
            dflt = setup.default_for(q, t)
            if assume_yes:
                raw = dflt
            elif q.kind == setup.BOOL:
                raw = click.confirm(f"  {q.prompt}", default=bool(dflt))
            else:
                shown = ", ".join(dflt) if isinstance(dflt, list) else dflt
                raw = click.prompt(f"  {q.prompt}", default=shown if shown is not None else "",
                                   show_default=shown is not None)  # fmt: skip
            value = setup.parse_answer(q, raw)
            if value is None and q.required:
                raise click.ClickException(f"{name}: {q.prompt.lower()} is required")
            answers[q.key] = value
        blocks.append(setup.source_block(t, name, answers))

    out.write_text(setup.render_config(blocks), encoding="utf-8")
    click.echo(f"\nwrote {out}")
    try:
        config = load(out)
    except ConfigError as exc:  # init wrote something load() refuses: a bug, not the user's fault
        raise click.ClickException(f"the config init wrote does not load: {exc}") from exc

    extras = {b["name"]: setup.missing_module(b["type"]) for b in blocks}
    extras = {k: v for k, v in extras.items() if v}
    if extras:
        click.echo(f"\nnot installed: the libraries for {', '.join(extras)}. Install them with:\n"
                   f"  {setup.install_hint(list(extras.values()))}")  # fmt: skip
    for src, var in setup.unset_secrets(blocks):
        click.echo(f"note: {src} reads its secret from ${var}, which is not set in this shell")

    click.echo("\nTesting each source (keycensus doctor):\n")
    _setup_logging(False)
    logging.getLogger().setLevel(logging.CRITICAL)
    diagnoses = [diagnose(r) for r in run_sources(config)]
    click.echo(render_text(diagnoses).rstrip())
    working = sum(1 for d in diagnoses if d.status != "failed")
    if not run_first_scan:
        click.echo(f"\nnext: keycensus scan -c {out} -o {out_dir}")
        return
    if not working:
        click.echo(f"\nNo source worked, so there is nothing to scan yet. Fix the above, then run:\n"
                   f"  keycensus doctor -c {out}\n  keycensus scan -c {out} -o {out_dir}")  # fmt: skip
        return
    click.echo(f"\nFirst scan ({working} of {len(diagnoses)} source(s) working):\n")
    try:
        ctx.invoke(scan, config_path=str(out), output_dir=out_dir)
    finally:
        click.echo(f"\nreport: {Path(out_dir) / 'report.html'}")


@main.command()
def collectors():
    """List available source types."""
    for name in sorted(REGISTRY):
        click.echo(f"{name:18} {DESCRIPTIONS.get(name, '')}")


@main.command()
def controls():
    """List the compliance controls findings map to."""
    for cid, c in CONTROLS.items():
        click.echo(f"{cid:24} {c['framework']:28} {c['title']}")


@main.command()
@click.option("-c", "--config", "config_path", required=True, type=click.Path(exists=True))
def validate(config_path):
    """Check a config file parses and every source type is known."""
    try:
        config = load(config_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    bad = [s for s in config.sources if s.type not in REGISTRY]
    for s in config.sources:
        mark = "?" if s.type not in REGISTRY else "ok"
        click.echo(f"{mark:3} {s.name} ({s.type})")
    if bad:
        raise click.ClickException(f"unknown source types: {', '.join(s.type for s in bad)}")
    try:
        pack = Policy.load(config.policy)
    except ValueError as exc:
        raise click.ClickException(f"policy {config.policy}: {exc}") from exc
    click.echo(f"policy: {pack.ref} ({pack.source})")
    if not pack.version:
        click.echo("warning: the policy pack has no version; scans will record only its digest", err=True)
    if pack.review_overdue():
        click.echo(f"warning: the policy pack was due for review on {pack.review_by}", err=True)


@main.group()
def policy():
    """Policy packs: show what one contains, validate a file, compare two versions."""


@policy.command("show")
@click.argument("pack", default="default")
@click.option("--as-of", "as_of", type=click.DateTime(formats=["%Y-%m-%d"]),
              help="Evaluate effective dates and schedules on this date instead of today.")  # fmt: skip
@click.option("--json", "as_json", is_flag=True)
def policy_show(pack, as_of, as_json):
    """Show a pack: version, dates, references, and every rule with its severity on that date.

    PACK is a built-in name (default, nist-pqc) or a YAML file."""
    import json

    try:
        pol = Policy.load(pack)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_of:
        pol.as_of = as_of.date()
    info = pol.describe()
    rules_out = [{"rule": rid, "severity": pol.severity(rid), "in_effect": pol.in_effect(rid),
                  "effective": str(r.get("effective")) if r.get("effective") else None,
                  "applies_to": r.get("applies_to"), "references": r.get("references") or []}
                 for rid, r in pol.rules.items()]  # fmt: skip
    if as_json:
        click.echo(json.dumps(info | {"rules": rules_out}, indent=2, default=str))
        return
    click.echo(f"{info['ref']}  ({info['source']}" + (f", extends {info['extends']})" if info["extends"] else ")"))
    click.echo(
        f"effective {info['effective'] or '-'}, review by {info['review_by'] or '-'}"
        + ("  (REVIEW OVERDUE)" if info["review_overdue"] else "")
        + f", evaluated on {info['evaluated_on']}"
    )
    click.echo(f"digest {info['digest']}")
    for ref in info["references"]:
        click.echo(f"  ref {ref.get('id')}: {ref.get('title', '')} {ref.get('url', '')}".rstrip())
    click.echo("")
    click.echo(f"{'rule':34} {'severity':9} {'in effect':10} scope")
    for r in rules_out:
        scope = ", ".join(f"{k}={','.join(v)}" for k, v in (r["applies_to"] or {}).items()) or "all"
        state = "yes" if r["in_effect"] else (f"from {r['effective']}" if r["effective"] else "no")
        click.echo(f"{r['rule']:34} {r['severity']:9} {state:10} {scope}")
    if info["upcoming"]:
        click.echo("\nupcoming:")
        for u in info["upcoming"]:
            click.echo(f"  {u['from']}  {u['rule']}: {u['change']}")


@policy.command("validate")
@click.argument("pack")
def policy_validate(pack):
    """Check a pack: unknown rules (with a suggestion), bad severities and dates, missing version.

    Exits 1 on an error. A missing version or review date is a warning."""
    try:
        pol = Policy.load(pack)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    warnings = []
    if not pol.version:
        warnings.append("no version: scans will record only the pack's digest")
    if not pol.review_by:
        warnings.append("no review_by date: nothing will prompt a review")
    elif pol.review_overdue():
        warnings.append(f"review was due on {pol.review_by}")
    for w in warnings:
        click.echo(f"warning: {w}", err=True)
    click.echo(
        f"ok: {pol.ref}, {sum(1 for r in pol.rules if pol.in_effect(r))} rules in effect, digest {pol.digest[:12]}"
    )


@policy.command("diff")
@click.argument("old")
@click.argument("new")
def policy_diff(old, new):
    """What changes between two packs (thresholds, severities, dates, scopes), for review before rollout."""
    import json

    from .analysis.policy import diff_policies

    try:
        a, b = Policy.load(old), Policy.load(new)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    changes = diff_policies(a, b)
    click.echo(f"{a.ref} -> {b.ref}: {len(changes)} change(s)")

    def show(v):
        return "-" if v is None else json.dumps(v, default=str)

    for c in changes:
        click.echo(f"  {c['what']}: {show(c['before'])} -> {show(c['after'])}")


@main.command()
@click.option("-c", "--config", "config_path", type=click.Path(exists=True),
              help="Sources YAML: run the sources now and explain the result.")  # fmt: skip
@click.option("-i", "--inventory", "inventory_path", type=click.Path(exists=True),
              help="An inventory.json from an earlier scan: explain it without scanning again.")  # fmt: skip
@click.option("-s", "--source", "names", multiple=True, help="Only these sources (repeatable).")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.option("-v", "--verbose", is_flag=True)
def doctor(config_path, inventory_path, names, as_json, verbose):
    """For each source: what it reached, what it missed and why, and the permission or file that fixes it.

    Exits 2 if a source failed and 6 if one was partial, like `scan --require-complete`."""
    import json

    from .doctor import diagnose, exit_code, render_json, render_text, run_sources

    _setup_logging(verbose)
    if not verbose:  # every error is in the report; the log lines would only repeat them
        logging.getLogger().setLevel(logging.CRITICAL)
    if bool(config_path) == bool(inventory_path):
        raise click.UsageError("give either --config (run the sources) or --inventory (explain an earlier scan)")
    if inventory_path:
        records = json.loads(Path(inventory_path).read_text(encoding="utf-8")).get("sources") or []
        if names:
            records = [r for r in records if r.get("name") in names]
    else:
        try:
            config = load(config_path)
            records = run_sources(config, list(names) or None)
        except (ConfigError, ValueError) as exc:
            raise click.ClickException(str(exc)) from exc
    if not records:
        raise click.ClickException("no sources to diagnose")
    diagnoses = [diagnose(r) for r in records]
    click.echo(json.dumps(render_json(diagnoses), indent=2) if as_json else render_text(diagnoses).rstrip())
    rc = exit_code(diagnoses)
    if rc:
        sys.exit(rc)


def _signing_key(config):
    if not config.signing:
        return None
    from .signing import SigningError, load_private_key

    try:
        return load_private_key(config.signing)
    except (SigningError, Exception) as exc:  # noqa: BLE001 - surface any key problem before scanning
        raise ConfigError(str(exc)) from exc


def _manifest_meta(config, policy_path, inv) -> dict:
    from .audit import policy_sha256
    from .model import iso

    return {"generated_at": iso(inv.generated_at), "config_sha256": config.config_sha256,
            "policy_sha256": policy_sha256(policy_path or config.policy)}  # fmt: skip


def _notify(cfg, classified, dry_run: bool, context: dict | None = None, audit=None):
    """Send classified changes to the webhook. Shared by `scan` and `diff`."""
    from .audit import webhook_sent
    from .notify import NotifyConfig, NotifyError, render_preview, send

    try:
        ncfg = NotifyConfig.from_dict(cfg.notifications if cfg else None)
    except NotifyError as exc:
        raise click.ClickException(str(exc)) from exc
    if ncfg is None:
        raise click.ClickException(
            "--notify needs a `notifications:` block in the config (and -c pointing at it). See docs/ALERTING.md."
        )
    result = send(classified, ncfg, context=context or {}, dry_run=dry_run)
    webhook_sent(audit, ncfg, result, len(classified))
    if dry_run:
        click.echo("")
        click.echo(f"webhook payload ({ncfg.format}, would POST to ${ncfg.url_env}):", err=True)
        click.echo(render_preview(result["payload"]) if result["payload"] else "(nothing to send)")
    elif result["sent"]:
        click.echo(f"notified: {ncfg.format} webhook accepted the change set", err=True)
    else:
        click.echo(f"not notified: {result['reason']}", err=True)


@main.command()
@click.option("--kinds", is_flag=True, help="Print every change kind this build can emit and its default urgency.")
@click.argument("before", type=click.Path(exists=True), required=False)
@click.argument("after", type=click.Path(exists=True), required=False)
@click.option("-c", "--config", "config_path", default=None, type=click.Path(exists=True))
@click.option("-f", "--format", "fmt", default="text", type=click.Choice(["text", "json"]), show_default=True)
@click.option("--include-ignored", is_flag=True, help="Also show changes classified as noise or good news.")
def changes(kinds, before, after, config_path, fmt, include_ignored):
    """Classify a diff into what should page and what can wait.

    \b
      keycensus changes --kinds                       the alerting vocabulary
      keycensus changes old/inventory.json new/inventory.json
    """
    import json as _json

    from .changes import classify, kinds_table, summarize
    from .changes import render_text as render_changes

    if kinds:
        click.echo(kinds_table().rstrip())
        return
    if not (before and after):
        raise click.ClickException("give two inventory.json files, or --kinds")

    from .diff import diff_files

    cfg = None
    if config_path:
        try:
            cfg = load(config_path)
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from exc
    try:
        classified = classify(diff_files(before, after), cfg.change_urgency if cfg else None)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc

    if fmt == "json":
        click.echo(
            _json.dumps(
                {"summary": summarize(classified), "changes": [c.to_dict() for c in classified]}, indent=2, default=str
            )
        )
    else:
        click.echo(render_changes(classified, include_ignored=include_ignored).rstrip())


@main.command()
@click.argument("before", type=click.Path(exists=True))
@click.argument("after", type=click.Path(exists=True))
@click.option(
    "-f",
    "--format",
    "fmt",
    default="text",
    type=click.Choice(["text", "markdown", "json", "review"]),
    show_default=True,
    help="review: the short summary to post on a pull or merge request.",
)
@click.option("-o", "--output", default=None, type=click.Path(), help="Write here instead of stdout.")
@click.option("--fail-on-new", default=None, type=click.Choice(SEVERITIES),
              help="Exit 3 if a finding that was not in BEFORE is at least this severe.")  # fmt: skip
@click.option("--fail-on-new-rule", "fail_on_new_rule", multiple=True, metavar="RULE",
              help="Exit 3 if AFTER has a finding of this rule (an id or a pattern) that BEFORE did not, whatever "
                   "its severity. Repeatable.")  # fmt: skip
@click.option("--fail-on-quantum-increase", is_flag=True,
              help="exit 3 if there are more quantum-vulnerable crypto calls in code (outside tests) "
                   "than in BEFORE.")  # fmt: skip
@click.option("--fail-on-change", is_flag=True, help="Exit 4 if anything at all changed (drift gate).")
@click.option("--fail-on-page", is_flag=True,
              help="Exit 5 if any change classified page-worthy appears (a key vanished, weakened, "
                   "became exportable ...). See `keycensus changes --kinds`.")  # fmt: skip
@click.option("-c", "--config", "config_path", default=None, type=click.Path(exists=True),
              help="Config file, for changes.urgency overrides and the notifications block.")  # fmt: skip
@click.option("--notify/--no-notify", default=False, help="POST the classified changes to the configured webhook.")
@click.option("--notify-dry-run", is_flag=True, help="Print the webhook payload instead of sending it.")
def diff(before, after, fmt, output, fail_on_new, fail_on_new_rule, fail_on_quantum_increase, fail_on_change,
         fail_on_page, config_path, notify, notify_dry_run):  # fmt: skip
    """What changed between two scans (two inventory.json files)."""
    from . import review
    from .changes import PAGE, classify
    from .changes import render_text as render_changes
    from .diff import RENDERERS, diff_dicts, load_inventory_dict

    if fail_on_new_rule:
        _check_rule_patterns(fail_on_new_rule, Policy.load(None))
    try:
        b_inv, a_inv = load_inventory_dict(before), load_inventory_dict(after)
        d = diff_dicts(b_inv, a_inv)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc

    cfg = None
    if config_path:
        try:
            cfg = load(config_path)
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from exc
    classified = classify(d, cfg.change_urgency if cfg else None)

    if fmt == "review":
        text = review.render(b_inv, a_inv, d, fail_on_new_rule, fail_on_quantum_increase)
    else:
        text = RENDERERS[fmt](d)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"wrote {output}", err=True)
    else:
        click.echo(text.rstrip())

    if fmt == "text" and classified:
        click.echo("")
        click.echo("by urgency (what would page vs what waits for the weekly digest):")
        click.echo(render_changes(classified).rstrip())

    if notify or notify_dry_run:
        _notify(cfg, classified, dry_run=notify_dry_run, context={"source": "diff"})

    if fail_on_page and any(c.urgency == PAGE for c in classified):
        n = sum(1 for c in classified if c.urgency == PAGE)
        click.echo(f"\nfailing: {n} page-worthy change(s) since BEFORE", err=True)
        sys.exit(5)

    worst = d.worst_new_severity()
    if fail_on_new and worst and SEV_RANK[worst] <= SEV_RANK[fail_on_new]:
        click.echo(f"\nfailing: new findings at or above '{fail_on_new}'", err=True)
        sys.exit(3)
    hit = review.gated(d, fail_on_new_rule)
    if hit:
        rules = ", ".join(sorted({f["rule_id"] for f in hit}))
        click.echo(f"\nfailing: {len(hit)} new finding(s) of {rules}", err=True)
        sys.exit(3)
    more = review.quantum_increase(b_inv, a_inv) if fail_on_quantum_increase else 0
    if more > 0:
        click.echo(f"\nfailing: {more} more quantum-vulnerable crypto call(s) in code than BEFORE", err=True)
        sys.exit(3)
    if fail_on_change and not d.empty:
        click.echo("\nfailing: inventory changed", err=True)
        sys.exit(4)


@main.command()
@click.option("-c", "--config", "config_path", required=True, type=click.Path(exists=True),
              help="Config with the applications: list (sources are not scanned).")  # fmt: skip
@click.option("-i", "--inventory", "inventory_path", default="out/inventory.json", show_default=True,
              type=click.Path(exists=True), help="A previous scan to link.")  # fmt: skip
@click.option("-o", "--output-dir", default="./out", show_default=True)
@click.option("-f", "--format", "formats", multiple=True, default=("json", "cbom", "csv", "html"),
              type=click.Choice(sorted(FORMATS)), show_default=True)  # fmt: skip
@click.option("-p", "--policy", "policy_path", default=None)
@click.option("--sbom", "sboms", multiple=True, type=click.Path(exists=True),
              help="Extra SBOMs to link as applications (metadata.component; auto-match only).")  # fmt: skip
@click.option("--cbom-version", type=click.Choice(["1.6", "1.7"]), default=None,
              help="CycloneDX version of cbom.json. Default: cbom.version in the config, else 1.6.")  # fmt: skip
def link(config_path, inventory_path, output_dir, formats, policy_path, sboms, cbom_version):
    """Link applications (SBOMs) to the assets of an existing scan, and rewrite the reports."""
    from .diff import load_inventory_dict
    from .linking import LinkingError, apply, impact
    from .model import Inventory

    try:
        config = load(config_path)
        policy = Policy.load(policy_path or config.policy)
        inv = Inventory.from_dict(load_inventory_dict(inventory_path))
        entries = list(config.applications) + [{"sbom": p} for p in sboms]
        if not entries and not config.cmdb:
            raise click.ClickException("nothing to link: add applications: or cmdb: to the config, or pass --sbom")
        apply(inv, entries, policy, base_dir=config.base_dir, auto_match=config.auto_match)
        if config.cmdb:
            from .cmdb import apply as cmdb_apply
            from .linking import unlinked_findings

            inv.cmdb = cmdb_apply(inv, config.cmdb, base_dir=config.base_dir)
            inv.findings = [f for f in inv.findings if f.rule_id != "unlinked-asset"] + unlinked_findings(inv, policy)
    except (ConfigError, LinkingError, ValueError, FileNotFoundError) as exc:
        raise click.ClickException(str(exc)) from exc
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in formats:
        _, filename = FORMATS[fmt]
        (out / filename).write_text(render_format(fmt, inv, cbom_version or config.cbom_version), encoding="utf-8")
        click.echo(f"wrote {out / filename}", err=True)
    click.echo("")
    for row in impact(inv):
        worst = row["worst_severity"] or "-"
        click.echo(f"  {row['name']:32} {row['assets']:4} assets  {row['findings']:4} findings  worst {worst}")
    s = inv.summary()
    if s.get("assets_unlinked"):
        click.echo(f"\n{s['assets_unlinked']} asset(s) not linked to any application")


@main.command()
@click.option("-c", "--config", "config_path", default=None, type=click.Path(exists=True),
              help="Config with a usage: block (sources are not scanned). Optional with --log.")  # fmt: skip
@click.option("-i", "--inventory", "inventory_path", default="out/inventory.json", show_default=True,
              type=click.Path(exists=True), help="A previous scan.")  # fmt: skip
@click.option("--log", "log_specs", multiple=True, metavar="TYPE:PATH",
              help="An audit log to read, e.g. cloudtrail:logs/ct/ or vault-audit:/var/log/vault/audit.log. "
                   "Types: cloudtrail, vault-audit, azure-keyvault, gcp-audit. Repeatable.")  # fmt: skip
@click.option("--window-days", type=click.IntRange(min=1), default=None,
              help="Only calls in the last N days before the scan. "
                   "Default: usage.window_days, else the whole log.")  # fmt: skip
@click.option("-o", "--output-dir", default="./out", show_default=True)
@click.option("-f", "--format", "formats", multiple=True, default=("json", "cbom", "csv", "html"),
              type=click.Choice(sorted(FORMATS)), show_default=True)  # fmt: skip
@click.option("-p", "--policy", "policy_path", default=None)
@click.option("--cbom-version", type=click.Choice(["1.6", "1.7"]), default=None,
              help="CycloneDX version of cbom.json. Default: cbom.version in the config, else 1.6.")  # fmt: skip
def usage(config_path, inventory_path, log_specs, window_days, output_dir, formats, policy_path, cbom_version):
    """Read key store audit logs: who actually used each key, next to who may use it."""
    from .diff import load_inventory_dict
    from .model import Inventory
    from .usage import LOG_TITLES, UsageError, apply, parse_log_spec

    try:
        config = load(config_path) if config_path else None
        policy = Policy.load(policy_path or (config.policy if config else "default"))
        inv = Inventory.from_dict(load_inventory_dict(inventory_path))
        logs = list(config.usage_logs if config else []) + [parse_log_spec(s) for s in log_specs]
        if not logs:
            raise click.ClickException("no audit log: add usage: logs to the config or pass --log TYPE:PATH")
        window = window_days or (config.usage_window_days if config else None)
        apply(inv, logs, policy, base_dir=config.base_dir if config else None, window_days=window)
    except (ConfigError, UsageError, ValueError, FileNotFoundError) as exc:
        raise click.ClickException(str(exc)) from exc
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    version = cbom_version or (config.cbom_version if config else "1.6")
    for fmt in formats:
        _, filename = FORMATS[fmt]
        (out / filename).write_text(render_format(fmt, inv, version), encoding="utf-8")
        click.echo(f"wrote {out / filename}", err=True)
    click.echo("")
    for lg in (inv.usage or {}).get("logs") or []:
        span = f"{(lg['from'] or '')[:10]} to {(lg['to'] or '')[:10]}" if lg["from"] else "no calls"
        click.echo(f"  {LOG_TITLES[lg['type']]:28} {lg['events']:6} calls  {lg['matched']:6} matched  {span}")
        if lg["unmatched_keys"]:
            click.echo(f"  {'':28} {lg['unmatched_keys']} key(s) used but not in the inventory")
    s = inv.summary()
    click.echo(f"\n{s['assets_usage_covered']} key(s) covered by a log: {s['assets_used']} used, "
               f"{s['assets_not_used']} not used in the window")  # fmt: skip


@main.group()
def upload():
    """Push scan results somewhere else."""


@upload.command("dtrack")
@click.option("--url", required=True, help="Dependency-Track API base URL, e.g. https://dtrack.example.com")
@click.option("--api-key-env", default="DTRACK_API_KEY", show_default=True, help="Env var holding the API key.")
@click.option("--api-key-file", default=None, type=click.Path(exists=True), help="Or a file holding the API key.")
@click.option("--cbom", "cbom_path", default="out/cbom.json", show_default=True, type=click.Path(exists=True))
@click.option("--project", default=None, help="Project name (created with --auto-create).")
@click.option("--version", "project_version", default=None, help="Project version, e.g. a date or git sha.")
@click.option("--project-uuid", default=None, help="Upload to an existing project by UUID instead of name.")
@click.option("--parent", default=None, help="Parent project name (portfolio grouping).")
@click.option("--parent-version", default=None)
@click.option("--auto-create/--no-auto-create", default=True, show_default=True)
@click.option("--latest/--no-latest", "is_latest", default=None, help="Mark this version as the project's latest.")
@click.option(
    "--wait/--no-wait", default=True, show_default=True, help="Wait until Dependency-Track processed the BOM."
)
@click.option("--timeout", default=120, show_default=True, help="Seconds to wait for processing.")
@click.option("--insecure", is_flag=True, help="Skip TLS verification (lab only).")
def upload_dtrack(url, api_key_env, api_key_file, cbom_path, project, project_version, project_uuid, parent,
                  parent_version, auto_create, is_latest, wait, timeout, insecure):  # fmt: skip
    """Upload the CBOM to OWASP Dependency-Track."""
    import os

    from .dtrack import DependencyTrack, DependencyTrackError

    api_key = Path(api_key_file).read_text(encoding="utf-8").strip() if api_key_file else os.environ.get(api_key_env)
    if not api_key:
        raise click.ClickException(f"no API key: set {api_key_env} or pass --api-key-file")
    dt = DependencyTrack(url, api_key, verify_tls=not insecure)
    try:
        token = dt.upload(cbom_path, project=project, version=project_version, project_uuid=project_uuid,
                          auto_create=auto_create, parent_name=parent, parent_version=parent_version,
                          is_latest=is_latest)  # fmt: skip
        click.echo(f"uploaded {cbom_path} (token {token})", err=True)
        if wait:
            if not dt.wait(token, timeout=timeout):
                raise click.ClickException(f"Dependency-Track did not finish processing within {timeout}s")
            click.echo("processed", err=True)
            if project:
                proj = dt.project(project, project_version)
                if proj:
                    click.echo(dt.project_url(proj))
    except DependencyTrackError as exc:
        raise click.ClickException(str(exc)) from exc


def _seconds(text: str) -> float:
    text = str(text).strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text[-1] in mult:
        return float(text[:-1]) * mult[text[-1]]
    return float(text)


@main.group()
def actions():
    """Writes that fix a finding, each one approved by a person: propose, approve, run. See docs/ACTIONS.md."""


def _actions_ctx(config_path):
    from .actions import Settings
    from .audit import AuditLog

    config = load(config_path)
    settings = Settings.from_config(config.actions, config.base_dir or ".")
    audit = AuditLog.from_config(config.audit) if config.audit else None
    return settings, audit


def _action_errors():
    from .actions import ActionError
    from .secrets import SecretError

    return (ConfigError, ActionError, SecretError, OSError, ValueError)


@actions.command("propose")
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
@click.option("-i", "--inventory", "inventory_path", default="out/inventory.json", show_default=True,
              type=click.Path(dir_okay=False))  # fmt: skip
@click.option("--rule", "rule_id", default=None, help="With --asset: propose the fix for this one finding.")
@click.option("--asset", "asset_id", default=None)
def actions_propose(config_path, inventory_path, rule_id, asset_id):
    """Propose the allowed fix for one finding, or (with neither --rule nor --asset) for every finding an allowed
    action can fix. Nothing is changed until a person approves and someone runs it."""
    import json as _json

    from .actions import ActionError, candidates, propose

    try:
        settings, audit = _actions_ctx(config_path)
        d = _json.loads(Path(inventory_path).read_text(encoding="utf-8"))
        pairs = [(rule_id, asset_id)] if rule_id or asset_id else [
            (f["rule_id"], f["asset_id"]) for _, f, _ in candidates(d, settings)]  # fmt: skip
        if (rule_id is None) != (asset_id is None):
            raise ActionError("give both --rule and --asset, or neither")
        settings.require_enabled()
        if not pairs:
            click.echo("nothing to propose: no finding of yours that an allowed action fixes")
        for r, a in pairs:
            req = propose(d, settings, r, a, proposed_by=f"cli:{os.environ.get('USER', 'unknown')}", audit=audit)
            mark = "existing" if req["existing"] else "proposed"
            click.echo(f"{mark} {req['id']}  {req['action']}  {req['will']}")
    except _action_errors() as exc:
        raise click.ClickException(str(exc)) from exc


@actions.command("list")
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
def actions_list(config_path):
    """Every request with its state: pending, approved, executed, unchanged, failed or expired."""
    from .actions import Queue

    try:
        settings, _ = _actions_ctx(config_path)
    except _action_errors() as exc:
        raise click.ClickException(str(exc)) from exc
    q = Queue(settings.queue)
    if not q.ids():
        click.echo(f"no requests in {settings.queue}")
    for rid in q.ids():
        req = q.read("requests", rid) or {}
        t = req.get("target") or {}
        what = t.get("arn") or f"{t.get('namespace')}/{t.get('name')}"
        click.echo(f"{rid}  {q.status(rid):9} {req.get('action')}  {what}")


@actions.command("show")
@click.argument("request_id")
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
def actions_show(request_id, config_path):
    """The request, exactly as it will be signed and run, with its approval and result."""
    import json as _json

    from .actions import Queue

    try:
        settings, _ = _actions_ctx(config_path)
        q = Queue(settings.queue)
        req = q.read("requests", request_id)
    except _action_errors() as exc:
        raise click.ClickException(str(exc)) from exc
    if req is None:
        raise click.ClickException(f"no request {request_id}")
    click.echo(_json.dumps({"request": req, "status": q.status(request_id), "approval": q.read("approvals", request_id),
                            "result": q.read("results", request_id)}, indent=2))  # fmt: skip


@actions.command("approve")
@click.argument("request_id")
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
@click.option("--key", "key_path", required=True, type=click.Path(exists=True, dir_okay=False),
              help="Your approver private key (keycensus actions approver-keygen).")  # fmt: skip
@click.option("--approver", default=None, help="Your name, recorded with the approval. Default: $USER.")
@click.option("--yes", is_flag=True, help="Do not ask to type the request id.")
def actions_approve(request_id, config_path, key_path, approver, yes):
    """Sign one request. Shows what it will do and asks you to type its id."""
    from .actions import Queue, approve, load_approver_key

    try:
        settings, audit = _actions_ctx(config_path)
        req = Queue(settings.queue).read("requests", request_id)
        if req is None:
            raise click.ClickException(f"no request {request_id}")
        click.echo(f"{req['action']}: {req['will']}")
        click.echo(f"for {req['finding']['rule_id']} ({req['finding'].get('severity')}), proposed by "
                   f"{req['proposed_by']} at {req['created']}; expires {req['expires']}")  # fmt: skip
        if not yes and click.prompt("Type the request id to approve it", default="", show_default=False) != request_id:
            raise click.ClickException("not approved")
        who = approver or os.environ.get("USER") or "unknown"
        approval = approve(settings, request_id, load_approver_key(key_path), who, audit=audit)
    except _action_errors() as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"approved {request_id} as {who} (key {approval['key_id']}). Run it: keycensus actions run {request_id}")


@actions.command("run")
@click.argument("request_ids", nargs=-1)
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
@click.option("--approved", "all_approved", is_flag=True, help="Run every approved request.")
def actions_run(request_ids, config_path, all_approved):
    """Run approved requests. Each is checked again first, runs at most once, and goes in the audit log."""
    from .actions import ActionError, Queue, run

    try:
        settings, audit = _actions_ctx(config_path)
        settings.require_enabled()
    except _action_errors() as exc:
        raise click.ClickException(str(exc)) from exc
    q = Queue(settings.queue)
    ids = list(request_ids) or ([r for r in q.ids() if q.status(r) == "approved"] if all_approved else [])
    if not ids:
        raise click.ClickException("name the request ids to run, or use --approved")
    failed = False
    for rid in ids:
        try:
            res = run(settings, rid, audit=audit)
        except ActionError as exc:
            click.echo(f"refused {rid}: {exc}", err=True)
            failed = True
            continue
        line = f"{res['status']} {rid}  {res['action']}"
        if res.get("note"):
            line += f": {res['note']}"
        if res.get("error"):
            line += f": {res['error']}"
            failed = True
        click.echo(line)
    if failed:
        sys.exit(1)


@actions.command("approver-keygen")
@click.argument("prefix")
def actions_approver_keygen(prefix):
    """PREFIX.pem (keep it to yourself) and PREFIX.pub.pem (add it to actions.approvers)."""
    from .signing import SigningError, keygen

    try:
        key, pub = keygen(prefix, ("ed25519",))
    except SigningError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"wrote {key} (private, mode 0600) and {pub}. Add {pub} to actions.approvers in the config.")


@main.group()
def tickets():
    """Jira or ServiceNow tickets for findings, and CSV / OSCAL POA&M exports. See docs/TICKETS.md."""


@tickets.command("sync")
@click.option("-c", "--config", "config_path", default="keycensus.yml", show_default=True)
@click.option(
    "-i",
    "--inventory",
    "inventory_path",
    default="out/inventory.json",
    show_default=True,
    type=click.Path(dir_okay=False),
)
@click.option("--apply", is_flag=True, help="Create and close tickets. Without it, only print what would happen.")
@click.option("-f", "--format", "fmt", default="text", show_default=True, type=click.Choice(["text", "json"]))
def tickets_sync(config_path, inventory_path, apply, fmt):
    """One ticket per finding: create the missing ones, close those whose finding is gone from a complete scan.
    Dry run unless --apply."""
    import json as _json

    from .audit import AuditLog
    from .secrets import SecretError
    from .tickets import TicketError, sync

    try:
        config = load(config_path)
        if not config.tickets:
            raise click.ClickException(f"{config_path} has no tickets: block (docs/TICKETS.md)")
        d = _json.loads(Path(inventory_path).read_text(encoding="utf-8"))
        audit = AuditLog.from_config(config.audit) if config.audit else None
        res = sync(d, config.tickets, apply=apply, audit=audit)
    except (ConfigError, TicketError, SecretError, OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if fmt == "json":
        click.echo(_json.dumps(res, indent=2))
    else:
        verb = "" if apply else "would "
        click.echo(f"{res['system']}: {verb}create {len(res['create'])}, {verb}close {len(res['close'])}, "
                   f"hold {len(res['held'])}, leave {res['unchanged']} open as they are")  # fmt: skip
        for f in res["create"]:
            click.echo(f"  + [{f['severity']}] {f['asset']}: {f['rule_id']}  ({f['fingerprint']})")
        for t in res["close"]:
            click.echo(f"  - {t['key']}  ({t['fingerprint']}): resolved in a complete scan")
        for t in res["held"]:
            click.echo(f"  = {t['key']}  ({t['fingerprint']}): held, {t['why']}")
        for k in res["created"]:
            click.echo(f"created {k['key']}")
        for k in res["closed"]:
            click.echo(f"closed {k['key']}")
        if not apply and (res["create"] or res["close"]):
            click.echo("dry run: nothing was changed. Run again with --apply to do it.")
    if res["errors"]:
        for e in res["errors"]:
            click.echo(f"error: {e}", err=True)
        sys.exit(1)


@tickets.command("export")
@click.option(
    "-i",
    "--inventory",
    "inventory_path",
    default="out/inventory.json",
    show_default=True,
    type=click.Path(dir_okay=False),
)
@click.option("-f", "--format", "fmt", default="csv", show_default=True, type=click.Choice(["csv", "oscal"]))
@click.option("--min-severity", default="low", show_default=True, type=click.Choice(list(SEVERITIES)))
@click.option(
    "--fix-owner",
    default="anyone",
    show_default=True,
    type=click.Choice(["anyone", "you", "public-ca", "os-vendor", "product-vendor"]),
)
@click.option("-o", "--output", default=None, help="Write here instead of stdout.")
def tickets_export(inventory_path, fmt, min_severity, fix_owner, output):
    """Every open finding as CSV, or as an OSCAL 1.1.2 plan of action and milestones (POA&M), for GRC tools."""
    import json as _json

    from .tickets import dumps_oscal, export_csv, export_oscal

    try:
        d = _json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"cannot read {inventory_path}: {exc}") from exc
    text = (export_csv(d, min_severity, fix_owner) if fmt == "csv"
            else dumps_oscal(export_oscal(d, min_severity, fix_owner)))  # fmt: skip
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"wrote {output}", err=True)
    else:
        click.echo(text.rstrip())


@main.command("pqc-plan")
@click.option(
    "-i",
    "--inventory",
    "inventory_path",
    default="out/inventory.json",
    show_default=True,
    type=click.Path(dir_okay=False),
)
@click.option(
    "--crqc-year",
    default=2035,
    show_default=True,
    type=int,
    help="Year assumed for a cryptographically relevant quantum computer (Z in Mosca's inequality).",
)
@click.option("-f", "--format", "fmt", default="text", show_default=True, type=click.Choice(["text", "json"]))
@click.option("-o", "--output", default=None, help="Write here instead of stdout.")
def pqc_plan(inventory_path, crqc_year, fmt, output):
    """Which application moves to post-quantum cryptography first, and why (Mosca's X + Y > Z, data
    classification, exposure, effort). See docs/PQC-TIMELINE.md#migration-order."""
    import json as _json

    from .analysis.migration import plan, render_text
    from .model import Inventory

    try:
        inv = Inventory.from_dict(_json.loads(Path(inventory_path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"cannot read {inventory_path}: {exc}") from exc
    p = plan(inv, today=inv.generated_at.date(), crqc_year=crqc_year)
    text = _json.dumps(p, indent=2) + "\n" if fmt == "json" else render_text(p)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"wrote the migration order for {len(p['applications'])} application(s) to {output}", err=True)
    else:
        click.echo(text.rstrip())


@main.command()
@click.option(
    "-i",
    "--inventory",
    "inventory_path",
    default="out/inventory.json",
    show_default=True,
    type=click.Path(dir_okay=False),
)
@click.option("--asset", "asset_ids", multiple=True, help="Plan for this asset id (kc-...). Repeatable.")
@click.option(
    "--min-severity",
    default="high",
    show_default=True,
    type=click.Choice(list(SEVERITIES)),
    help="Without --asset: plan for every asset with a finding at or above this severity.",
)
@click.option("--top", default=10, show_default=True, help="Without --asset: at most this many plans.")
@click.option(
    "--everyone",
    is_flag=True,
    help="Without --asset: also plan for findings someone else fixes (public CAs, OS and product vendors).",
)
@click.option("-f", "--format", "fmt", default="markdown", show_default=True, type=click.Choice(["markdown", "json"]))
@click.option("-o", "--output", default=None, help="Write here instead of stdout.")
def triage(inventory_path, asset_ids, min_severity, top, everyone, fmt, output):
    """Remediation plans and draft tickets from a scan: owner, blast radius, due date, steps. Read-only;
    no model, no network. See docs/TRIAGE.md."""
    import json as _json

    from .triage import TriageError, plan_for, queue, render_markdown

    try:
        d = _json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"cannot read {inventory_path}: {exc}") from exc
    try:
        plans = [plan_for(d, a) for a in asset_ids] if asset_ids else queue(d, min_severity, top, everyone)
    except TriageError as exc:
        raise click.ClickException(str(exc)) from exc
    text = _json.dumps(plans, indent=2, default=str) + "\n" if fmt == "json" else render_markdown(plans)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"wrote {len(plans)} plan(s) to {output}", err=True)
    else:
        click.echo(text.rstrip())


@main.command()
@click.option("-i", "--inventory", "inventory_path", default="out/inventory.json", show_default=True,
              type=click.Path(dir_okay=False),
              help="The inventory.json a scan wrote; re-read when it changes.")  # fmt: skip
@click.option("--redact-paths", is_flag=True,
              help="Replace file paths with path:<hash> surrogates before anything reaches the model.")  # fmt: skip
@click.option("--audit-log", "audit_path", default=None, type=click.Path(dir_okay=False),
              help="Append every tool call to this hash-chained audit log (audit verify).")  # fmt: skip
@click.option("--allow-proposals", "actions_config", default=None, type=click.Path(dir_okay=False),
              help="A config whose actions: block is enabled: adds the propose_action tool, which queues a fix "
                   "for a person to approve. Without it every tool is read-only.")  # fmt: skip
def mcp(inventory_path, redact_paths, audit_path, actions_config):
    """Serve the inventory to an AI agent as read-only MCP tools, over stdin and stdout. See docs/MCP.md."""
    from .audit import AuditLog
    from .mcp_server import InventoryStore, Server, serve

    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)  # stdout carries the protocol only
    if not Path(inventory_path).is_file():
        click.echo(f"warning: {inventory_path} does not exist yet; tools answer once a scan writes it", err=True)
    audit = AuditLog(audit_path) if audit_path else None
    settings = None
    if actions_config:
        from .actions import ActionError, Settings

        try:
            config = load(actions_config)
            settings = Settings.from_config(config.actions, config.base_dir or ".")
            settings.require_enabled()
        except (ConfigError, ActionError) as exc:
            raise click.ClickException(str(exc)) from exc
        if audit is None and config.audit:
            audit = AuditLog.from_config(config.audit)
    serve(Server(InventoryStore(inventory_path, redact_paths=redact_paths), audit, settings))


@main.command()
@click.option("--out", "prefix", default="keycensus-signing", show_default=True,
              help="Writes PREFIX.pem (private, mode 0600) and PREFIX.pub.pem.")  # fmt: skip
@click.option("--algorithm", type=click.Choice(["both", "ed25519", "ml-dsa-65"]), default="both", show_default=True,
              help="both: an Ed25519 and an ML-DSA-65 (post-quantum) key in each file; every scan gets both "
                   "signatures.")  # fmt: skip
def keygen(prefix, algorithm):
    """Create the signing keys for signed scan records: Ed25519 and ML-DSA-65."""
    from .signing import ALGORITHMS, SigningError
    from .signing import keygen as make_keys

    try:
        key_path, pub_path = make_keys(prefix, ALGORITHMS if algorithm == "both" else (algorithm,))
    except SigningError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"private key: {key_path}  (point signing.private_key_file at it; keep it from everyone else)")
    click.echo(f"public key:  {pub_path}  (give this to whoever verifies: keycensus verify OUT --public-key ...)")


@main.command()
@click.argument("output_dir", type=click.Path(exists=True, file_okay=False))
@click.option("--public-key", "public_key", required=True, type=click.Path(exists=True))
@click.option("--tsa-ca-file", default=None, type=click.Path(exists=True),
              help="Root(s) of the timestamp authority, to trust manifest.json.tsr.")  # fmt: skip
@click.option("--require-timestamp", is_flag=True, help="Fail unless a timestamp from a trusted TSA is present.")
@click.option("--require-ml-dsa", is_flag=True, help="Fail unless the post-quantum ML-DSA-65 signature is verified.")
def verify(output_dir, public_key, tsa_ca_file, require_timestamp, require_ml_dsa):
    """Check a signed scan folder: signatures, trusted timestamp, then every file's hash. Exit 1 if anything is off."""
    from .signing import SigningError, load_public_key, verify_dir

    try:
        ok, lines = verify_dir(output_dir, load_public_key(public_key), tsa_ca_file, require_timestamp,
                               require_ml_dsa)  # fmt: skip
    except SigningError as exc:
        raise click.ClickException(str(exc)) from exc
    for line in lines:
        click.echo(line)
    if not ok:
        click.echo("\nverification FAILED", err=True)
        sys.exit(1)
    click.echo("\nverified")


@main.group()
def audit():
    """The hash-chained audit log."""


@audit.command("verify")
@click.argument("path", type=click.Path(exists=True, dir_okay=False))
@click.option("--hmac-key-env", default=None, help="Env var holding the HMAC key, if the log was written with one.")
@click.option("--hmac-key-file", default=None, type=click.Path(exists=True))
def audit_verify(path, hmac_key_env, hmac_key_file):
    """Check every link in the chain. Exit 1 at the first broken one."""
    from .audit import verify as verify_chain

    key = None
    if hmac_key_file:
        key = Path(hmac_key_file).read_text(encoding="utf-8").strip().encode()
    elif hmac_key_env:
        val = os.environ.get(hmac_key_env)
        if not val:
            raise click.ClickException(f"env var {hmac_key_env} is not set")
        key = val.encode()
    ok, n, msg = verify_chain(path, key)
    click.echo(msg)
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
