# Tickets and GRC exports

`keycensus triage` drafts a ticket per problem. `keycensus tickets` turns findings into tracked work: one
Jira issue or ServiceNow record per finding, never two, closed only when a complete scan shows the fix. For
GRC tools it exports the open findings as CSV or as an OSCAL plan of action and milestones (POA&M).

## Configure

```yaml
tickets:
  system: jira                       # or servicenow
  url: https://example.atlassian.net
  project: SEC                       # jira: project key
  issue_type: Task                   # jira, default Task
  username: svc-keycensus@example.com
  token_env: JIRA_TOKEN              # or token_file, token_vault, token_aws_secret, ... (SECRETS.md)
  done_transition: Done              # jira: the transition that closes an issue
  min_severity: high                 # findings at or above this get a ticket (default high)
  fix_owner: you                     # yours only (default); or anyone (POLICY.md#who-can-fix-it)
  labels: [keycensus]
```

```yaml
tickets:
  system: servicenow
  url: https://example.service-now.com
  table: incident                    # default incident; any task table works
  username: svc_keycensus
  password_env: SN_PASSWORD
  assignment_group: Crypto Operations
  close_fields: {state: "6", close_code: "Solved (Permanently)"}   # the default, for incident
```

Jira Cloud uses basic authentication with an API token; for Jira Server or Data Center with a personal
access token, set `auth: bearer` (or leave out `username`). The URL must be `https://`.

| System | Permissions the account needs |
|---|---|
| Jira | Browse projects, Create issues, Add comments, Transition issues, in that one project |
| ServiceNow | Read, create and write on the table (for `incident`, the `itil` role or a narrower custom one) |

## Sync

```bash
keycensus tickets sync -c keycensus.yml -i out/inventory.json            # dry run: prints the plan
keycensus tickets sync -c keycensus.yml -i out/inventory.json --apply    # creates and closes
```

```
jira: would create 2, would close 1, hold 0, leave 5 open as they are
  + [critical] legacy.batch: cert-expired  (3f1c0b2e9a7d4c51)
  + [high] old.reporting: weak-key-size  (9b7e2d41c0a8f366)
  - SEC-41  (deadbeefdeadbeef): resolved in a complete scan
dry run: nothing was changed. Run again with --apply to do it.
```

Nothing is written without `--apply`: the flag is the approval, given by a person or by a pipeline step
someone reviewed. With an `audit:` block, every create and close is in the hash-chained audit log
(`ticket_created`, `ticket_closed`, with the ticket key and the finding's fingerprint).

How it decides:

- A finding's fingerprint is a hash of its rule and its asset id. Jira carries it as the label
  `keycensus-<fingerprint>` (plus `keycensus`), ServiceNow as `correlation_id` `keycensus:<fingerprint>`.
  Before creating anything, keycensus lists the open tickets that carry one, so a finding never gets two
  tickets, however often the sync runs.
- A ticket is closed only when its finding is gone from a **complete** scan. After a partial or failed
  scan, tickets whose findings are missing are held, not closed, because the scan could not show the fix.
  A finding carried forward from a source the scan could not reach stays open.
- A finding that is still open but now outside the filter (its severity dropped below `min_severity`, say)
  keeps its ticket.
- keycensus creates and closes. It never edits, reassigns or reopens a ticket, so the work people record
  in it is theirs. A closed ticket whose finding comes back gets a new ticket.

The ticket text is the triage plan for the asset ([TRIAGE.md](TRIAGE.md)): owner, what uses it, due date,
steps and what a scan must show, with a priority from the severity (Jira priority; ServiceNow urgency and
impact).

The MCP server has no ticket tool on purpose: an AI agent can draft with `triage`, and a person or a
reviewed pipeline files with `tickets sync --apply` ([ROADMAP.md](ROADMAP.md#ai-agent)).

## Exports for GRC tools

```bash
keycensus tickets export -i out/inventory.json -f csv -o findings.csv
keycensus tickets export -i out/inventory.json -f oscal --min-severity high -o poam.json
```

The CSV has one row per finding: fingerprint, severity, rule, title, asset, source, whose fix it is, owner,
due date and why, controls, detail, remediation, whether it was re-verified, and the policy pack. The OSCAL
document is a plan of action and milestones (OSCAL 1.1.2) with one risk and one POA&M item per finding;
each risk has the severity, fingerprint, rule, fix owner and controls as properties and the due date as
its deadline. UUIDs come from the fingerprints, so the same finding keeps the same UUID across exports and
a GRC tool can update rather than duplicate. Both default to every open finding (`--min-severity low`,
`--fix-owner anyone`).
