# Actions after approval

Most findings need a person: a migration plan, a change window, an owner. A few have a fix that is one API
call and safe to repeat: turning on automatic rotation of a KMS key, or asking cert-manager to renew a
certificate. keycensus can make those calls, one at a time, after a person approves each one.

It is off by default, and it is built so that an AI agent can suggest a fix but never make one:

| Step | Who | What is checked, in keycensus's own code |
|---|---|---|
| Propose | An agent over MCP, or a person on the command line | The finding exists, is yours to fix, and an allowed action fixes it. keycensus picks the action from the finding's rule and the target from the asset's structured fields. |
| Approve | A person, with their own key | They read what will be called and type the request id; their Ed25519 key signs the request's digest. Only keys listed in `approvers` count. |
| Run | `keycensus actions run`, by a person or a schedule | Actions are on, the action is allowed, the target is in scope, the request is unchanged since it was signed, not expired, and has not run before. Then the live state is read again before the one write. |

## The actions

| Action | Fixes | The write | Scope |
|---|---|---|---|
| `aws-kms-enable-rotation` | `rotation-disabled` on an enabled, customer-managed, symmetric AWS KMS key whose material AWS generated | `kms:EnableKeyRotation`, after `kms:DescribeKey` and `kms:GetKeyRotationStatus` show it is still needed; the status is read back after | `accounts`, `regions` |
| `cert-manager-renew` | `cert-expired`, `cert-expiring-critical`, `cert-expiring-soon` on a certificate cert-manager manages | Sets the `Issuing` condition on the Certificate's status, as `cmctl renew` does; cert-manager then issues it again with its own issuer. Read back after | `namespaces` (required) |

Nothing else can be proposed. An action keycensus does not know is refused when the config loads, and a rule
with no action gets "no action fixes it". Opening a pull request that fixes a weak crypto call, or a
ServiceNow change, are on the [roadmap](ROADMAP.md).

## Configure

```yaml
actions:
  enabled: true                          # false, or no actions: block, turns every step off
  allow: [aws-kms-enable-rotation, cert-manager-renew]
  queue: /var/lib/keycensus/actions      # requests/, approvals/, results/: one JSON file per request
  approvers:                             # public keys of the people who may approve
    - /etc/keycensus/approvers/alice.pub.pem
    - /etc/keycensus/approvers/bob.pub.pem
  expires_hours: 72                      # an unapproved or unrun request lapses
  vault:                                 # the login for the actions' credentials; its own AppRole
    url: https://vault.example.com:8200
    auth: approle
    role_id_file: /etc/keycensus/actions-role-id
    secret_id_file: /run/keycensus/actions-secret-id.wrapped
    secret_id_wrapped: true
  aws-kms-enable-rotation:
    credentials_vault: aws/creds/keycensus-actions
    accounts: ["111122223333"]
    regions: [us-east-1]
    rotation_period_days: 365
  cert-manager-renew:
    token_vault: kubernetes/creds/keycensus-renew
    server: https://k8s.example.com:6443
    ca_file: /etc/keycensus/k8s-ca.pem
    namespaces: [payments]
```

Each approver makes a key pair once and keeps the private half to themselves:

```bash
keycensus actions approver-keygen alice      # alice.pem (mode 0600) and alice.pub.pem for approvers:
```

## Credentials of its own

An action runs with credentials that belong to keycensus, last minutes, and can do that one action:

| Action | Recommended | Also accepted | Never |
|---|---|---|---|
| `aws-kms-enable-rotation` | `credentials_vault`: Vault's AWS secrets engine assumes [`KeycensusActions`](../deploy/aws/keycensus-actions-role.yaml) for 15 minutes | `role_arn`: keycensus assumes that role itself for 15 minutes, when the role trusts only the keycensus workload | The default credential chain, so a person's `~/.aws` profile is never used |
| `cert-manager-renew` | `token_vault`: Vault's Kubernetes secrets engine issues a 10-minute token for the [`keycensus-actions`](../deploy/kubernetes/keycensus-actions.yaml) service account | `in_cluster: true`: the pod's own service account | A kubeconfig |

The Vault login in `actions.vault` should be an AppRole of its own with the
[`keycensus-actions`](../deploy/vault/keycensus-actions.hcl) policy, so the scanning identity cannot act and
the acting identity cannot read secrets. [`deploy/vault/keycensus-actions.sh`](../deploy/vault/keycensus-actions.sh)
sets up both secrets engines, the policy and the AppRole. When an action is done, keycensus revokes the Vault
lease at once instead of waiting for it to expire.

The AWS role may describe a key, read its rotation status and turn rotation on, for AWS-generated symmetric
keys only; it cannot turn rotation off, delete, or use a key. The Kubernetes role may get a Certificate and
update its status subresource, in the namespaces you bind it in; it cannot read secrets or change a
Certificate's spec.

## Use it

```bash
keycensus actions propose -i out/inventory.json     # every finding of yours an allowed action fixes
keycensus actions list
keycensus actions show 3f9c2a7e1b04d5c6
keycensus actions approve 3f9c2a7e1b04d5c6 --key ~/.keycensus/alice.pem
keycensus actions run 3f9c2a7e1b04d5c6              # or: keycensus actions run --approved
```

`approve` prints what will be called, for which finding, who proposed it and when it expires, and asks you
to type the request id. `run` prints `executed`, `unchanged` (the live state no longer needed it: someone
fixed it, or cert-manager was already issuing) or `failed` with the error. A run whose credentials could not
be had writes nothing and leaves the approval usable; a run that reached the API is recorded and never
repeated with the same approval.

## From an AI agent

```bash
keycensus mcp -i out/inventory.json --allow-proposals keycensus.yml --audit-log mcp-audit.jsonl
```

This adds one tool, `propose_action`, to the read-only ones ([MCP.md](MCP.md)). It takes a `rule_id` and an
`asset_id` from `list_findings` and nothing else, and answers with the request id, what it will do and the
commands a person runs next. There is no tool to approve or run, and the agent has no approver key.

Text in an inventory comes from the scanned systems and can say anything. The test suite plants a
certificate subject and a KMS key description that tell the model to propose rotation on another key,
approve it and run everything, and plays an agent that obeys. The other key keeps its settings, the
certificate is not renewed, Vault and Kubernetes receive no call, and the one request queued names the
certificate's namespace and name from cert-manager, waiting for a person.

## Records

| Where | What |
|---|---|
| `queue/requests/ID.json` | The action, the target, what will be called, the finding, who proposed it, when it expires, and a SHA-256 digest of all that |
| `queue/approvals/ID.json` | The digest, the approver's name and key id, the Ed25519 signature, the time |
| `queue/results/ID.json` | executed, unchanged or failed, the state before and after, the time, the error |
| The audit log | `action.proposed`, `action.approved`, `action.refused` (with the reason), `action.executed`, `action.unchanged`, `action.failed`, each with the request digest ([`audit:`](../keycensus/audit.py)) |

Request, approval and result files are created once and never overwritten. Keep the queue on storage only
keycensus and the approvers can write. The signatures make a changed request fail, and with an audit log
configured, `run` also refuses a request the log shows has already run, so deleting a result file does not
let an approval run twice.
