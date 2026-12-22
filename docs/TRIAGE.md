# Triage: from findings to a plan

A scan tells you what is wrong. Someone still has to work out who owns each problem, what breaks if it is
fixed, which findings belong in the same change, and when it is due. `keycensus triage` does that work and
drafts the ticket.

```bash
keycensus triage -i out/inventory.json                      # the assets that need work first (high and above)
keycensus triage -i out/inventory.json --min-severity medium --top 25
keycensus triage -i out/inventory.json --asset kc-7e00240af963
keycensus triage -i out/inventory.json -f json -o plans.json
keycensus triage -i out/inventory.json --everyone            # also findings a public CA or a vendor fixes
```

The same plans are available to an AI agent as the `triage` tool of [`keycensus mcp`](MCP.md).

## What a plan holds

| Part | Where it comes from |
|---|---|
| Priority | The worst finding: critical is P1, high P2, medium P3, the rest P4 |
| Due date and why | The earliest of: the scan date for a critical or high finding, the certificate's expiry for an expiring certificate, the earliest client date for the P-256 CA distrust (2027-02-23 for a chain Windows rejects, 2027-03-15 otherwise), and the post-quantum date the asset falls under (from the executive summary's milestones) |
| Owner | The owner of each application linked to the asset (`applications:`, SBOM linking, the CMDB), then CODEOWNERS for code findings. With neither, the plan says the owner is unknown and suggests who to ask: the principals the key store authorises or the audit log saw |
| Blast radius | Linked applications, authorised consumers (`used_by`), callers seen in audit logs (a caller that was only refused is left out), other copies of the same key or certificate, related assets (issuer, signed-by) and the places in code |
| Findings | Every finding on the asset, most severe first, with its controls |
| Same problem elsewhere | Each non-informational rule that also fires on other assets, with a count and examples: fix them in the same change |
| Steps | Find the owner if unknown, agree a change window with everything that uses it, change every copy, then each finding's remediation |
| Done when | The rules that must stop firing on this asset id in a complete scan |
| Ticket | A title and a Markdown body for Jira, ServiceNow or a pull request, ready to review |

The queue (no `--asset`) covers findings that are yours to fix ([who can fix it](POLICY.md#who-can-fix-it));
`--everyone` adds those a public CA, the OS vendor or a product vendor fixes, and their plans say so. It ranks
assets by worst finding, then by how much uses them, then by how many findings
they have, then by name.

## Read-only and repeatable

Triage reads `inventory.json` and nothing else: no network, no key store, no model. The same inventory always
gives the same plans, so a plan can be checked against the scan it came from, and an agent that presents a
plan cannot have invented the owner or the blast radius. Nothing is filed: the ticket is a draft for a person.
To file and track them, `keycensus tickets sync --apply` keeps one Jira or ServiceNow ticket per finding and
closes it when a complete scan shows the fix ([TICKETS.md](TICKETS.md)). Acting on systems is a later step
on the [roadmap](ROADMAP.md#ai-agent), behind an approval.

## CODEOWNERS

The `code` collector reads `CODEOWNERS`, `.github/CODEOWNERS`, `.gitlab/CODEOWNERS` or `docs/CODEOWNERS` in
each repository it scans and records, on every code asset, the owners of the files it was found in
(`extra.codeowners`). GitHub's rules apply: the last matching line wins, a leading `/` anchors to the root,
`*` stays within a directory and `**` crosses directories.

## Getting better owners

Most plans in a new deployment say "owner unknown", because nothing links keys to applications yet. That is
worth knowing in itself, and it is fixed at the source: declare `applications:` with an `owner` and the keys
they use ([LINKING.md](LINKING.md)), and the next scan's plans name them.
