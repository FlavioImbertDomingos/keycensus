# Agents and a central server

From 0.42.0; retention, backup and restore, verification and the measured scale limit from 0.43.0. Every rule
in this document is checked by `tests/test_agent_server.py` and, across network
namespaces, by `tests/integration/agent_server_check.py` in CI.

An organization rarely has one place that can reach everything. The PCI segment, the plant network, each
cloud account and each data center are separate zones, and a scan run from one of them sees that zone only.
Today each zone produces its own `inventory.json`. This design adds one agent per zone, which scans and
pushes its results out, and a central server, which merges them into one inventory and serves the reports
`keycensus serve` serves today.

The web UI, retention and the scale test are later steps (see the end).

## Rules

1. Agents connect out to the server. The server never connects into a zone, so no zone needs a new inbound
   firewall rule.
2. The server sends agents nothing but a status code. It cannot tell an agent what to scan. An agent's
   config lives with the agent and changes through the zone's own change process. A compromised server
   therefore cannot turn the agents into scanners of anything it likes, from inside every zone.
3. Every result is signed by the agent's own key and checked against the key registered for that agent.
   A result that fails any check changes nothing and goes in the audit log.
4. Each agent may report only the sources registered for it. An agent in the plant network cannot write,
   replace or empty the PCI zone's results.
5. An agent that stops reporting never makes a key disappear or a finding close. Its sources are shown as
   not reporting, and their assets are carried forward with `observed: false`, as a failed source is today.
6. keycensus stays read-only toward scanned systems. Agents run the same collectors with the same read-only
   credentials as `keycensus scan`.

## The parts

```
   zone: pci                    zone: plant                      central
 +--------------------+      +--------------------+      +----------------------------+
 | keycensus agent    |      | keycensus agent    |      | keycensus server           |
 |  collectors        |      |  collectors        |      |  verify, store, merge      |
 |  sign, spool, send | ---> |  sign, spool, send | ---> |  policy, report, metrics   |
 +--------------------+      +--------------------+      |  /report.html /cbom.json   |
          |  HTTPS, outbound only                        |  MCP, tickets, Dependency- |
          +--------------------------------------------> |  Track, as today           |
                                                         +----------------------------+
```

### Agent

`keycensus agent -c agent.yml` runs the collectors on its interval, the same code `keycensus scan` runs, up
to the point before policy. It does not grade anything: the server applies one policy to everything, so a
zone cannot run a softer policy than the rest.

```yaml
agent:
  name: pci-east                      # as registered on the server
  server: https://keycensus.example.com:9743
  server_name: keycensus-prod         # the server's name; part of what each result is signed for
  ca_file: /etc/keycensus/server-ca.pem   # optional; the system store otherwise
  private_key_file: /etc/keycensus/agent.pem   # or private_key_env, _vault, ... as in signing:
  interval: 1h
  spool: /var/lib/keycensus/spool
  spool_max: 24                       # results kept while the server is unreachable
sources:
  - {name: pci-east-hsm, type: pkcs11, ...}
  - {name: pci-east-tls, type: tls, ...}
```

Run it with `keycensus agent -c agent.yml`, or `--once` from cron or a CI job. The agent uses the
standard proxy variables (`HTTPS_PROXY`) when a zone's only way out is a proxy.

`keycensus keygen --out pci-east` makes the key pair with the code that signs manifests today: an Ed25519
and an ML-DSA-65 key by default, or one of them with `--algorithm`. The private key never leaves the agent's
host.

### Server

`keycensus server run -c server.yml` is `keycensus serve` with one change: the inventory is built from the
results agents push, instead of from collectors it runs itself. It can also run sources of its own, for the
zone it sits in. Everything downstream works as it does on a single scan: policy, applications, CMDB,
observed use, the report, the CBOM, Prometheus metrics, change notifications, `tickets sync`, the
Dependency-Track upload, signed manifests and `keycensus mcp` on the written inventory.

```yaml
server:
  name: keycensus-prod                # part of what each result is signed for; see Replay
  listen: 0.0.0.0
  port: 9743
  tls: {cert_file: /etc/keycensus/tls.crt, key_file: /etc/keycensus/tls.key}
  state: /var/lib/keycensus/server.db
  stale_after: 3h                     # an agent silent this long is shown as not reporting
  max_result_mb: 64
  clock_skew: 15m                     # how far ahead of the server's clock a result may be dated
  retention: 90d                      # keep every accepted result this long; "forever" keeps them all
  rebuild_after: 60s                  # at most one rebuild this often, however many agents push
serve:                                # the read side, unchanged: tokens, public paths, TLS
  auth: {tokens: [{name: grafana, token_env: KC_TOKEN_GRAFANA}]}
audit: {path: /var/log/keycensus/audit.jsonl, hmac_key_env: KEYCENSUS_AUDIT_KEY}
```

The push endpoint and the read endpoints are on separate ports. The report and the CBOM keep their bearer
tokens. The push endpoint needs no token, since the signature is the credential, and serves nothing.

## Enrollment and revocation

A person registers each agent on the server, with its public key and the sources it may report:

```bash
keycensus server agents add pci-east -c server.yml --key pci-east.pub.pem --zone pci --sources pci-east-hsm,pci-east-tls
keycensus server agents list -c server.yml
keycensus server agents revoke pci-east -c server.yml --reason "host rebuilt"
```

The server stores the key fingerprints, not the key file path. A source name belongs to one agent at a time,
and `add` refuses a name another agent holds. Revoking is immediate: the next result from that agent is
refused. Its sources are then shown as not reporting, and their assets carried forward, until a person
moves the sources to another agent or removes them with `agents remove-source`. A new key for the same agent
is `agents rekey`, which revokes the old fingerprint in the same step.

There is no self-enrollment and no shared enrollment secret. Every agent is added by a person on
the server, and each `add`, `rekey`, `revoke` and `remove-source` goes in the audit log.

## A result

One push carries one complete run of the agent's sources:

```json
{
  "format": "keycensus-agent-result/1",
  "server": "keycensus-prod",
  "agent": "pci-east",
  "seq": 1842,
  "sent_at": "2027-01-12T14:00:03Z",
  "keycensus": "0.42.0",
  "config_sha256": "…",
  "sources": [ {"name": "pci-east-hsm", "type": "pkcs11", "assets": [...], "coverage": {...}, "error": null} ]
}
```

The body is gzip-compressed JSON. The agent signs `keycensus-agent-result/1`, a newline, and the hex SHA-256
of the uncompressed body, with each of its keys, and sends the signatures in headers
(`KeyCensus-Signature-Ed25519`, `KeyCensus-Signature-ML-DSA-65`). The format line keeps a result's
signature from ever being taken for a signed scan manifest, should someone use one key for both.
`sources` holds the collectors' results as they are in `inventory.json` today (`SourceResult.to_dict`),
before policy.

## What the server checks, in order

| Check | Refused with |
|---|---|
| The compressed body is under `max_result_mb`, and decompresses to under eight times that | 413 |
| `agent` is registered and not revoked | 403 |
| Every signature the agent's registration has a key for is present and valid. An agent registered with both algorithms must send both. | 403 |
| `server` is this server's name | 403 |
| `seq` is higher than the last accepted from this agent | 409 |
| `sent_at` is no more than `clock_skew` (15 minutes) ahead of the server's clock | 400 |
| Every source in `sources` is registered to this agent | 403, and nothing in the result is used |
| Each source parses as a `SourceResult`, and every asset in it names that source | 400 |

Only then is the result stored, and the inventory rebuilt. The response is `202` with an empty body, or the
status code and a one-line reason. Every refusal goes in the audit log with the agent name, the reason and
the result's SHA-256, never its content.

### Replay, and late results

A captured result cannot be sent again: its `seq` is no longer higher than the last one accepted. It cannot
be sent to another keycensus server either, such as staging, because `server` is inside what was signed.

A result that arrives late, from the spool after an outage or held back by someone on the path, is accepted
if its `seq` is still the highest, and is dated by its signed `sent_at`, never by when it arrived. The
agent's last report, and so `stale_after`, go by `sent_at`: an old result delivered late shows as old.
(The draft of this design exempted spooled results from a 15-minute window with an unsigned flag. Dating
by `sent_at` closes the same gap without a flag anyone on the path could set.)

The agent's `seq` is the larger of its last one plus one and the time in milliseconds, so an agent whose
spool was lost still sends a number the server takes.

### Offline buffering

The agent writes each result to its spool (mode 0600, the same care as an `inventory.json`) before sending,
and deletes it once the server answers 202. While the server is unreachable, results queue up to
`spool_max`, oldest dropped first, with a warning. When the server comes back, the agent sends them oldest
first. A result the server refuses (400, 403, 413) is never retried: it is logged and moved to
`spool/refused/` for a person to see. A 409 means the server already has that result or a newer one, and
the agent drops it.

## Merging

The server keeps the latest accepted result of every source. On each accepted result, debounced to at most
once a minute, it builds the inventory the way `keycensus scan` does: every source's latest result, in a
stable order, the previous inventory as the baseline for `carry_forward`, then policy and everything after.

A source whose agent has not reported within `stale_after` is treated as a failed source: `error` is
"agent pci-east has not reported since 2027-01-12 14:00", its assets are carried forward with
`observed: false`, and their findings stay open, marked not re-verified. The coverage report and a
Prometheus gauge, `keycensus_agent_last_report_timestamp_seconds`, show each agent's last report.

Each asset records the agent that saw it (`extra.agent`), so the report can be filtered by zone.

## Storage

One SQLite file, behind a small interface so that Postgres can replace it if a larger estate needs it:

| Table | Holds |
|---|---|
| `agents` | name, zone, key fingerprints, status, last `seq`, last report, registered by and when |
| `sources` | source name, owning agent |
| `results` | the latest accepted result per source, which the inventory is built from |
| `bundles` | every accepted result as it arrived: the compressed body, its signatures and the agent's key at the time |
| `history` | which source each bundle covered, and when it was sent |

A 0.42.0 state file is upgraded in place the first time 0.43.0 opens it.

### Retention, and the inventory at a past date

Every accepted result is kept for `retention` (90 days by default), then dropped at the next rebuild. Each
source's latest result always stays, however old. To see what the estate looked like on a given date:

```bash
keycensus server inventory -c server.yml --at 2027-01-31T00:00Z -o jan31
```

writes the inventory, report, CBOM and CSV built from each source's newest result sent at or before that time,
graded with today's policy. A source whose result was older than `stale_after` at that time is shown as not
observed, as it would have been then.

### Verifying what is stored

```bash
keycensus server verify -c server.yml
```

checks every stored result against the signatures it arrived with and the agent key registered when it was
accepted (so results from before a `rekey` still verify). With `audit:` configured, it first verifies the
audit log's hash chain, then checks that each result's key is one the log shows registered for that agent
(`agent.added`, `agent.rekeyed`). Someone with write access to the database who replaces a result and the key
stored beside it is caught by that second check. Exit 1 if any result does not verify.

### Backup and restore

```bash
keycensus server backup /backups/keycensus-2027-01-31.db -c server.yml     # while the server runs
keycensus server restore /backups/keycensus-2027-01-31.db -c server.yml --force   # with the server stopped
```

`backup` uses SQLite's online backup, so the copy is consistent while agents push; it checks the copy's
integrity and store version, and writes `server.backup` in the audit log. `restore` checks the same before it
replaces the state file, and refuses without `--force` if one exists. After a restore, results the server
accepted between the backup and the restore are gone; each agent's next result is accepted, because agents
number their results by time. A result captured in that window could be accepted again, dated by its own
signed time.

## Scale

Measured by `tests/integration/agent_server_scale.py`, which pushes signed results through the server's
checks and store and then times a full rebuild. CI runs it on every change (the `scale` job) and fails if the
rebuild takes over 2 minutes or memory goes over 3 GB.

| Agents | Assets | Accept, slowest result | Rebuild | Peak memory | State file | HTML report | CBOM |
|---|---|---|---|---|---|---|---|
| 5 | 5,000 | 0.03 s | 1.2 s | 163 MB | 9 MB | 10 MB | 11 MB |
| 50 | 100,000 | 0.07 s | 34 s | 2.1 GB | 115 MB | 199 MB | 215 MB |

Measured on 2 CPU cores and 8 GB of memory, Python 3.13, with a synthetic estate of certificates and RSA and EC
keys (about 1.7 findings per asset). Of the 34 seconds, 28 go to the HTML report and the CBOM. At 100,000
assets the HTML report is too large for a browser: use the CBOM, `inventory.json`, the metrics in Grafana, or
`keycensus server inventory` filtered by zone. Size the server at about 2 GB of memory per 100,000 assets.

## Audit events

`agent.added`, `agent.rekeyed`, `agent.revoked`, `agent.source_removed`, `result.accepted` (agent,
`result_seq`, sources, asset count, SHA-256), `result.refused` (agent, reason, SHA-256), `server.backup` and
`server.restored`, next to the events `serve` already writes. The server and the CLI commands beside it append
to the same log; a file lock keeps them on one hash chain.

## Tests in CI

The `agents` job runs a server and two agents in separate network namespaces, each agent with a source of its own
(a SoftHSM token and a TLS endpoint), and checks:

1. Both zones' assets appear in the server's inventory, each with its agent.
2. Neither agent namespace can be reached from the server's namespace, so the server cannot connect into
   them, and the results still arrive.
3. A replayed result, a result for another server name, and a result with one byte changed are refused, and
   each refusal is in the audit log.
4. Agent B sends a result for agent A's source: refused, and A's assets are unchanged.
5. Agent B is revoked: its next result is refused, and its assets are carried forward, not removed.
6. Agent A's server path is cut for three intervals, then restored: the queued results arrive in order, and
   no finding closed in between.
7. The server restarts: agents, last `seq` and results survive.
8. A result over `max_result_mb`, and one that decompresses past the limit, are refused before parsing.
9. A backup taken while the server runs, `server verify` with the audit log, and a restore onto the stopped
   server, which then takes the agent's next result.
10. The server's audit log verifies at the end, with every agent, result, revocation and backup event in it.

## Not yet

- The web UI with roles.
- Postgres, and more than one server instance.
- Mutual TLS. The signature authenticates the agent; mutual TLS would add a second PKI to run.
- Pushing config to agents. By rule 2, this stays out.

## Decisions

1. SQLite first, behind the `Store` interface; Postgres if the scale test needs it.
2. Both signatures by default, as `keygen` makes today. An agent registered with both must send both.
3. The server can run sources of its own, for the zone it sits in, and merges them with the agents'.
4. 15 minutes of clock skew, applied to results dated ahead of the server's clock (see Replay, and late
   results).
