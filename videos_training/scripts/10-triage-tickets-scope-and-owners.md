# KeyCensus training 10: Triage, tickets, PCI scope and owners

Linking keys to applications and CMDB owners, tagging PCI DSS scope, reading key store audit logs for observed use, remediation plans with keycensus triage, Jira and ServiceNow tickets, GRC exports, and diffs with page and digest alerts.

## Welcome

Screen: `01-title.png`

A list of findings is not a plan. This episode covers what turns it into one: who owns each key, which ones are in PCI DSS scope, who actually uses them, a remediation plan per asset, tickets in Jira or ServiceNow, and alerts when the estate changes between scans.

## Owners

Screen: `02-linking.png`

Ownership first, because every other step needs it. KeyCensus uses three kinds of evidence. What the key store already knows: KMS grants and key policies, Google IAM bindings, Vault policies, CipherTrust owners, and who requested each AD CS certificate. What you declare in the applications block, optionally backed by an SBOM, with automatic matching when a consumer's name contains the application's name. And what the audit logs show, which we come to in a minute.

Screen: `03-cmdb.png`

If your applications are already in ServiceNow, point the cmdb block at an export. Each row is an application with an owner, and assets match by hostname, cloud account or tag. When two rows match the same asset, KeyCensus never picks one: it lists both with the reason, for a person to settle. The CMDB's data classification also feeds the post-quantum plan.

## PCI DSS scope

Screen: `04-pci-tag.png`

PCI DSS scope is something only you know, so you tag it. pci_scope true on a source puts everything it finds in scope; pci_scope_endpoints takes patterns for sources where only some endpoints carry card data; false records that you reviewed a source and it is out. And an application tagged in scope brings every key linked to it.

Screen: `05-pci-untagged.png`

Untagged is never treated as out of scope. An assessor asks how you know a system does not carry card data, and silence is not an answer. So the report lists every untagged endpoint and says the scope is not complete until each one is tagged in or out.

## Observed use

Screen: `06-usage.png`

Next, who actually uses each key. Give KeyCensus the key stores' audit logs: CloudTrail, the Vault audit device, Azure Key Vault audit events, or Google Cloud audit logs. Only real cryptographic calls count, such as encrypt, decrypt and sign; management calls are skipped, and refused calls are counted apart. Each key gets its callers, how often and when last.

Screen: `07-usage-cfg.png`

Configure the logs under a usage block and they are read on every scan, or read them later against an existing inventory with keycensus usage. Two results matter most. Keys covered by a log but not used in the window are candidates for retirement, with a key-not-used finding. And consumers allowed to use a key that never did are candidates for removing a grant.

## Triage

Screen: `08-triage.png`

Now triage. keycensus triage writes a remediation plan for each asset with a high or critical finding: the asset, its due date, its owner, what uses it, every finding on it, where the same problem appears elsewhere, the steps, and what a scan must show for it to be done. It uses no model and no network; the same scan always gives the same plan.

## Tickets

Screen: `09-tickets-cfg.png`

Tickets turn those plans into tracked work. Configure Jira or ServiceNow under a tickets block: the URL, the project or table, an account with a token from your secret store, and which findings get a ticket, by default high and above, and only the ones that are yours.

Screen: `10-tickets-sync.png`

tickets sync is a dry run until you add apply; that flag is the approval. Each finding has a fingerprint, carried as a Jira label or a ServiceNow correlation ID, so a finding never gets two tickets however often the sync runs. A ticket closes only when its finding is gone from a complete scan; after a partial scan it is held, because the scan could not show the fix. KeyCensus creates and closes, and never edits or reassigns, so what people write in a ticket stays theirs.

Screen: `11-export.png`

For GRC tools, tickets export writes every open finding as CSV, or as an OSCAL plan of action and milestones with stable identifiers, so an assessor's tool can import the same items scan after scan.

## Change and alerts

Screen: `12-diff.png`

Last, change. Scan with a baseline, the previous inventory, and KeyCensus writes a diff. Between these two scans someone removed a private key file, added an RSA-1024 certificate for a partner, and rotated a Vault key. The diff lists assets added, removed and changed, new findings, and resolved ones.

Screen: `13-urgency.png`

Then it sorts the changes by urgency. A key that disappeared and a new high finding page someone now. A new asset, low findings and a rotation wait for the weekly digest. You can re-map any kind, post page-worthy changes to Slack or Teams through a webhook, or alert on the Prometheus metrics that keycensus serve exports.

## Summary

Screen: `14-summary.png`

To remember: owners come first, from your declarations, the key stores, SBOMs and the CMDB. Tag PCI scope in and out, because untagged is never out. Triage plans the work, tickets sync with apply files it, and only a complete scan closes it. And scanning with a baseline tells you what changed. Next, the last episode: outputs, automation and AI agents.
