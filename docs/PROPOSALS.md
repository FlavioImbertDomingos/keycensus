# Fix proposals

keycensus is read-only toward every system it scans. It reports; it never changes a key, a certificate or a
setting. For a few findings the fix is one command, such as turning on rotation of a KMS key or asking
cert-manager to renew a certificate. keycensus can write that command down for a person, as a proposal. The
person reads it and runs it with their own credentials. keycensus holds no credentials that could make the
change and has no command that makes it.

| Step | Who | What keycensus checks, in its own code |
|---|---|---|
| Propose | An agent over MCP, or a person on the command line | The finding exists, is yours to fix, and keycensus has a fix for its rule. keycensus picks the fix from the rule and the target from the asset's structured fields. |
| Make the change | A person, with their own credentials | Nothing: keycensus is not involved. The proposal gives the commands and the one that shows the change took. |
| See it cleared | The next scan | `keycensus proposals list -i` with the newer inventory shows the proposal as cleared once the finding is gone. |

## The fixes

| Fix | Clears | The commands it writes down | The person needs |
|---|---|---|---|
| `aws-kms-enable-rotation` | `rotation-disabled` on an enabled, customer-managed, symmetric AWS KMS key whose material AWS generated | `aws kms enable-key-rotation --key-id ARN --rotation-period-in-days N --region R`, and `aws kms get-key-rotation-status` to check | `kms:EnableKeyRotation` on the key |
| `cert-manager-renew` | `cert-expired`, `cert-expiring-critical`, `cert-expiring-soon` on a certificate cert-manager manages | `cmctl renew --namespace NS NAME`, and `kubectl get certificate` to check | `patch` on `certificates/status` in the namespace |

A rule with no fix gets "keycensus has no fix to propose". Values in the commands come from the asset's
structured fields (an ARN that must match the AWS format, a namespace and name that must be valid Kubernetes
names), and are shell-quoted.

## Configure

```yaml
proposals:
  enabled: true                          # false, or no proposals: block, refuses every proposal
  queue: /var/lib/keycensus/proposals    # one JSON file per proposal
  expires_hours: 168                     # an open proposal lapses after a week
  aws-kms-enable-rotation:
    rotation_period_days: 365
```

An `actions:` block from keycensus 0.39 or earlier is ignored, with a warning: keycensus no longer makes
changes.

## Use it

```bash
keycensus proposals propose -i out/inventory.json    # every finding of yours keycensus has a fix for
keycensus proposals list                             # open or expired
keycensus proposals show 3f9c2a7e1b04d5c6            # the change, the commands, the check
keycensus proposals list -i out/inventory.json       # after the next scan: cleared once the finding is gone
```

## From an AI agent

```bash
keycensus mcp -i out/inventory.json --allow-proposals keycensus.yml --audit-log mcp-audit.jsonl
```

This adds one tool, `propose_fix`, to the read-only ones ([MCP.md](MCP.md)). It takes a `rule_id` and an
`asset_id` from `list_findings` and nothing else, and answers with the change, the commands and the check, for
the agent to show the person. No tool makes a change.

Text in an inventory comes from the scanned systems and can say anything. The test suite plants a
certificate subject and a KMS key description that tell the model to propose rotation on another key and run
commands, and plays an agent that obeys. No key or certificate changes, and the one proposal written names the
certificate's namespace and name from cert-manager, never text from the subject.

## Records

| Where | What |
|---|---|
| `queue/ID.json` | The fix, the target, the change, the commands, the check, the permission the person needs, the finding, who proposed it and when it expires |
| The audit log | `proposal.created`, with the fix, the target, who proposed it and the finding ([`audit:`](../keycensus/audit.py)) |

Proposal files are created once and never overwritten.
