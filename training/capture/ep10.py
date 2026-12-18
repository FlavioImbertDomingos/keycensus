"""Episode 10: triage, tickets, PCI scope, owners, observed use and change alerts."""

from common import EPISODES, REPO, Screens, find, seg, term_lines, work, write_episode

EP = "10"
s = Screens(EPISODES / EP / "screens", EP, "Episode 10 · Acting on results")
S = []
D = REPO / "docs"

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 10",
            "Triage, tickets, scope and owners",
            "From a list of findings to owned, tracked work, and an alert when something changes.",
        ),
        """A list of findings is not a plan. This episode covers what turns it into one: who owns each key,
             which ones are in PCI DSS scope, who actually uses them, a remediation plan per asset, tickets in
             Jira or ServiceNow, and alerts when the estate changes between scans.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(D / "LINKING.md", "## Three kinds of evidence", upto="## What you get", name="linking"),
        """Ownership first, because every other step needs it. KeyCensus uses three kinds of evidence. What
             the key store already knows: KMS grants and key policies, Google IAM bindings, Vault policies,
             CipherTrust owners, and who requested each AD CS certificate. What you declare in the applications
             block, optionally backed by an SBOM, with automatic matching when a consumer's name contains the
             application's name. And what the audit logs show, which we come to in a minute.""",
        "Owners",
    )
)

S.append(
    seg(
        s.doc(D / "LINKING.md", "## Owners from the CMDB", upto="## Link helper", name="cmdb"),
        """If your applications are already in ServiceNow, point the cmdb block at an export. Each row is
             an application with an owner, and assets match by hostname, cloud account or tag. When two rows
             match the same asset, KeyCensus never picks one: it lists both with the reason, for a person to
             settle. The CMDB's data classification also feeds the post-quantum plan.""",
        None,
    )
)

S.append(
    seg(
        s.doc(D / "PCI-SCOPE.md", "## Tag what carries PAN", upto="## What you get", name="pci-tag"),
        """PCI DSS scope is something only you know, so you tag it. pci_scope true on a source puts
             everything it finds in scope; pci_scope_endpoints takes patterns for sources where only some
             endpoints carry card data; false records that you reviewed a source and it is out. And an
             application tagged in scope brings every key linked to it.""",
        "PCI DSS scope",
    )
)

S.append(
    seg(
        s.doc(D / "PCI-SCOPE.md", "## Why untagged is not", name="pci-untagged"),
        """Untagged is never treated as out of scope. An assessor asks how you know a system does not carry
             card data, and silence is not an answer. So the report lists every untagged endpoint and says the
             scope is not complete until each one is tagged in or out.""",
    )
)

S.append(
    seg(
        s.doc(D / "OBSERVED-USE.md", "## Logs it reads", upto="## Configuration", name="usage"),
        """Next, who actually uses each key. Give KeyCensus the key stores' audit logs: CloudTrail, the
             Vault audit device, Azure Key Vault audit events, or Google Cloud audit logs. Only real
             cryptographic calls count, such as encrypt, decrypt and sign; management calls are skipped, and
             refused calls are counted apart. Each key gets its callers, how often and when last.""",
        "Observed use",
    )
)

S.append(
    seg(
        s.doc(D / "OBSERVED-USE.md", "## Configuration", upto="## What a key gets", name="usage-cfg"),
        """Configure the logs under a usage block and they are read on every scan, or read them later
             against an existing inventory with keycensus usage. Two results matter most. Keys covered by a
             log but not used in the window are candidates for retirement, with a key-not-used finding. And
             consumers allowed to use a key that never did are candidates for removing a grant.""",
    )
)

tri = work("triage.txt")
S.append(
    seg(
        s.terminal(term_lines("keycensus triage -i out/inventory.json --top 1", tri), name="triage", font=21),
        """Now triage. keycensus triage writes a remediation plan for each asset with a high or critical
             finding: the asset, its due date, its owner, what uses it, every finding on it, where the same
             problem appears elsewhere, the steps, and what a scan must show for it to be done. It uses no model
             and no network; the same scan always gives the same plan.""",
        "Triage",
    )
)

S.append(
    seg(
        s.doc(D / "TICKETS.md", "## Configure", upto="## Sync", name="tickets-cfg"),
        """Tickets turn those plans into tracked work. Configure Jira or ServiceNow under a tickets block:
             the URL, the project or table, an account with a token from your secret store, and which findings
             get a ticket, by default high and above, and only the ones that are yours.""",
        "Tickets",
    )
)

S.append(
    seg(
        s.doc(D / "TICKETS.md", "## Sync", upto="## Exports for GRC tools", name="tickets-sync"),
        """tickets sync is a dry run until you add apply; that flag is the approval. Each finding has a
             fingerprint, carried as a Jira label or a ServiceNow correlation ID, so a finding never gets two
             tickets however often the sync runs. A ticket closes only when its finding is gone from a complete
             scan; after a partial scan it is held, because the scan could not show the fix. KeyCensus creates
             and closes, and never edits or reassigns, so what people write in a ticket stays theirs.""",
    )
)

csv = work("tickets.csv")
csv_lines = [l[:100] + ("…" if len(l) > 100 else "") for l in csv.split("\n")[:12]]
S.append(
    seg(
        s.terminal(
            term_lines(
                "keycensus tickets export -i out/inventory.json -f csv --min-severity high", "\n".join(csv_lines)
            ),
            name="export",
            font=21,
        ),
        """For GRC tools, tickets export writes every open finding as CSV, or as an OSCAL plan of action and
             milestones with stable identifiers, so an assessor's tool can import the same items scan after
             scan.""",
    )
)

diff = work("diff-scan.txt")
dpart = diff[diff.index("keycensus diff:") :]
dl = term_lines("keycensus scan -c keycensus.yml -o out --baseline last/inventory.json", "...\n" + dpart, cols=104)
urg = find(dl, "by urgency")
S.append(
    seg(
        s.terminal(dl[:urg], name="diff", font=22),
        """Last, change. Scan with a baseline, the previous inventory, and KeyCensus writes a diff. Between
             these two scans someone removed a private key file, added an RSA-1024 certificate for a partner, and
             rotated a Vault key. The diff lists assets added, removed and changed, new findings, and resolved
             ones.""",
        "Change and alerts",
    )
)

S.append(
    seg(
        s.terminal(dl[urg:], name="urgency", font=22),
        """Then it sorts the changes by urgency. A key that disappeared and a new high finding page someone
             now. A new asset, low findings and a rotation wait for the weekly digest. You can re-map any kind,
             post page-worthy changes to Slack or Teams through a webhook, or alert on the Prometheus metrics
             that keycensus serve exports.""",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "<b>Owners</b> first: <code>applications</code>, key store consumers, SBOMs and the <b>CMDB</b>",
                "Tag <b>PCI scope</b> in and out; untagged is never out",
                "<code>triage</code> plans, <code>tickets sync --apply</code> files, a <b>complete</b> scan closes",
                "Scan with <code>--baseline</code> to see and alert on what changed. Next: outputs, automation and AI agents",
            ],
            name="summary",
        ),
        """To remember: owners come first, from your declarations, the key stores, SBOMs and the CMDB. Tag PCI
    scope in and out, because untagged is never out. Triage plans the work, tickets sync with apply files it,
    and only a complete scan closes it. And scanning with a baseline tells you what changed. Next, the last
    episode: outputs, automation and AI agents.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "triage-tickets-scope-and-owners",
        "title": "KeyCensus training 10: Triage, tickets, PCI scope and owners",
        "description": (
            "Linking keys to applications and CMDB owners, tagging PCI DSS scope, reading key store audit "
            "logs for observed use, remediation plans with keycensus triage, Jira and ServiceNow tickets, "
            "GRC exports, and diffs with page and digest alerts."
        ),
        "links": [
            "Triage: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/TRIAGE.md",
            "Tickets: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/TICKETS.md",
        ],
    },
    S,
)
