# Diff mode — what changed since the last scan

An inventory is only interesting the second time you take it. Diff mode compares two
`inventory.json` files (the JSON output of `keycensus scan`) and answers:

* **What appeared / disappeared** — new keys, deleted certificates, a source that vanished.
* **What changed on the things that stayed** — state, expiry, last rotation, rotation setting,
  algorithm/size/curve, exportability, hardware backing, purposes, TLS version, legacy TLS versions
  accepted, key exchange (TLS 1.3 group or SSH kex), fingerprint, location.
* **Which findings are new and which were resolved** — matched by `(rule, asset)`.
* **Which sources broke or got fixed** — a collector that errored this time but not last time.

Assets are matched by their stable id (`source` + `kind` + native id — ARN, key URI, PKCS#11 id,
cert serial…). Rotating a key in Azure/GCP/Vault keeps the same id (version-less), so it shows as
`last_rotated` changing, not as a delete + create. Renaming a *source* in the config changes every
id under it — the diff will honestly say everything was removed and added.

## Commands

```bash
# compare two scans
keycensus diff out/2026-08-01/inventory.json out/2026-09-01/inventory.json
keycensus diff old.json new.json -f markdown -o CHANGES.md
keycensus diff old.json new.json -f json | jq .summary

# scan and diff in one go: also writes out/diff.json, out/diff.md and out/review.md
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json

# the short summary for a pull or merge request comment
keycensus diff old.json new.json -f review
```

### Exit codes (CI gates)

| Command | Flag | Exit | Meaning |
|---|---|---|---|
| `scan` | `--fail-on high` | 1 | any finding ≥ high exists (absolute gate) |
| `scan` | *(always)* | 2 | a source failed to scan |
| `scan` / `diff` | `--fail-on-new high` | 3 | a finding ≥ high exists **that was not in the baseline** (drift gate: existing debt is tolerated, new debt is not) |
| `scan` / `diff` | `--fail-on-new-rule RULE` | 3 | a finding of that rule (an id or a pattern such as `quantum-*`) that was not in the baseline, whatever its severity |
| `scan` / `diff` | `--fail-on-quantum-increase` | 3 | more quantum-vulnerable crypto calls in code, outside tests, than in the baseline ([CI.md](CI.md)) |
| `diff` | `--fail-on-change` | 4 | anything at all changed (change-freeze gate) |
| `scan` | `--fail-on-page` | 5 | a page-worthy change since the baseline |
| `scan` | `--require-complete` | 6 | a source failed or did not scan its whole scope (coverage gate) |

### When a scan could not look

An asset that was in the baseline and is missing now is **removed** only if its source scanned the part
that holds it. If the source failed, or was partial and the asset sat in the part it missed (a denied
region, a forbidden namespace, an unreadable path), the asset is **unverified** instead, and so are its
findings: neither removed nor resolved. `diff.json` lists them under `assets_unverified` and
`findings_unverified`, and `changes` classifies them as `asset-unverified` (digest) next to the
`source-broken` or `source-partial` page that explains why.

`scan --baseline` goes one step further and carries those assets forward into the new inventory with
`observed: false` and the time they were last seen, so the report, the CBOM and the next diff still have
them and their findings stay open, marked "not re-verified". `--no-carry-forward` turns that off.
`keycensus serve` always carries forward from its previous scan.

### A copy is not a deletion

When a record is removed but the same certificate or key pair is still seen somewhere else (see
[IDENTITY.md](IDENTITY.md)), the removed record carries `elsewhere`, the places it is still seen, and the text
output says "also seen: ...". `changes` classifies it as `asset-copy-removed`, a digest. The last copy going
away is still `asset-removed`, which pages.

### Why a finding changed

Every new and resolved finding in `diff.json` has a `cause`:

| Cause | Means |
|---|---|
| `asset` | The asset appeared, disappeared or changed (a new key, a rotation, a re-issued certificate). |
| `policy` | The asset did not change, and the policy pack did: a different version, or the same version with different content (the digests differ). The diff names both packs under `policy_changed`. |
| `time` | Neither changed. Time did it: a key aged past its cryptoperiod, a certificate entered its expiry window, or a dated rule took effect. |

A finding that is still there with a different severity is listed under `findings_regraded`, with
`severity_before` and the same causes. A pack's `schedule:` step that has just passed shows up here as
`time`. The text and Markdown output tag the policy and time ones, so a review can tell "the estate got
worse" from "we raised the bar".

`--fail-on-new` is the one most teams want in a pipeline: it lets you adopt keycensus on an estate
with known problems and still block *new* ones.

## Several scans in one report

```bash
keycensus merge web1=out/web1/inventory.json web2=out/web2/inventory.json out/cloud -o out/all
```

`merge` reads each `inventory.json` in full and applies the policy again, so the combined report has every asset
and finding the parts have. A part is named after its folder unless you write `NAME=PATH`, and its sources appear
as `web1: files`. Nothing is scanned. Links to applications, CMDB owners and observed use are not carried over:
run `keycensus link` on the result.

## Example output

```
keycensus diff: 2026-08-01T02:00:11Z -> 2026-09-01T02:00:09Z

assets: +2 -1 ~3    findings: +2 resolved 1    worst new: high

added (2):
  + kv-payments/tde-2026 [RSA-3072] active
  + gcp-payments/dek-eu [AES-256] active

removed (1):
  - app-certs/legacy-portal [RSA-2048]

changed (3):
  ~ vault-prod/dek [AES-256]
      last_rotated: 2026-05-01T00:00:00Z -> 2026-08-28T00:00:00Z
  ~ luna-payments/pin-kek [3DES-192]
      state: active -> deactivated
  ~ edges/api.example.com:443 [EC-P-256]
      expires: 2026-09-10T00:00:00Z -> 2027-09-10T00:00:00Z
      fingerprint_sha256: 3f…a1 -> 9c…04

new findings (2):
  ! [high    ] dek-eu — Key has no automatic rotation
  ! [medium  ] tde-2026 — Exportable key

resolved findings (1):
  ✓ [critical] api.example.com:443 — Certificate expires in 9 days
```

`diff.md` is the same as a Markdown report (tables), `diff.json` the machine-readable form:

```json
{"tool": "keycensus-diff", "before": "...", "after": "...",
 "summary": {"assets_added": 2, "assets_removed": 1, "assets_changed": 3, "findings_new": 2,
             "findings_new_by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
             "findings_resolved": 1, "sources_broken": 0, "worst_new_severity": "high"},
 "assets_added": [...], "assets_removed": [...], "assets_changed": [{"id": "...", "changes": {"state": {"before": "active", "after": "deactivated"}}}],
 "findings_new": [...], "findings_resolved": [...], "sources": {"added": [], "removed": [], "broken": [], "fixed": []}}
```

## Keeping a baseline

Anything that keeps the previous `inventory.json` works: a directory per scan date, an artifact in your
CI system, an S3 prefix. The Helm chart's CronJob keeps `/out/latest` on a PVC and diffs against it
automatically. In GitHub Actions:

```yaml
- uses: actions/download-artifact@v4
  with: { name: keycensus-baseline, path: last }
  continue-on-error: true
- run: keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-new high
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: keycensus-baseline, path: out/inventory.json, overwrite: true }
```

## From a diff to an alert

A diff is a report; an alert needs to know which changes are worth interrupting someone for. `keycensus
changes` classifies every change into a **kind** with an **urgency** (`page` / `digest` / `ignore`),
`serve` exports it as `keycensus_change_total{kind,urgency}`, and a webhook can post the page-worthy
ones straight to Slack or Teams.

```bash
keycensus changes --kinds                              # the vocabulary and its default urgency
keycensus changes before/inventory.json out/inventory.json
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-page   # exit 5
```

See **[ALERTING.md](ALERTING.md)** for the metric names, the shipped alert rules, the urgency table and
how to re-map it for your estate.
