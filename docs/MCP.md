# AI agents: the inventory as MCP tools

<img width="1233" alt="An AI agent asks keycensus mcp which keys must move before the 2030 post-quantum date and answers from the pqc_plan result; the eleven read-only tools and the guardrails" src="img/ai-agent-mcp.png" />

`keycensus mcp` gives an AI agent read-only access to the inventory a scan wrote, over the Model Context
Protocol (MCP). With it, any assistant or agent framework that speaks MCP (desktop assistants, coding agents,
agent SDKs) can answer questions about your keys and certificates from the inventory itself instead of
from a pasted report:

- "What should I fix first, and how?"
- "What do I tell the board?"
- "Which applications still use RSA-1024, and which of those keys are on more than one host?"
- "What must move before the 2030 post-quantum date, and who owns it?"
- "What changed since yesterday's scan that I should look at now?"
- "Is this inventory complete? What could the scan not see, and what permission would fix it?"

The scanner itself does not change. Findings are still made by the policy engine, the same way on every
run, so they stay audit evidence. The agent reads the result; it does not decide what is a finding.

## Run it

```bash
keycensus scan -c keycensus.yml -o out                 # or keycensus serve; any scan that writes out/
keycensus mcp --inventory out/inventory.json
```

The command speaks MCP on stdin and stdout, so you do not run it by hand: the MCP client starts it. It
re-reads `inventory.json` whenever the file changes, so a scheduled scan keeps the answers current without
restarting anything. Run the scan with `--baseline` and the `changes` tool can say what changed.

### An MCP client

Most clients take a JSON entry like this one in their settings (the file and the menu differ by client):

```json
{
  "mcpServers": {
    "keycensus": {
      "command": "keycensus",
      "args": ["mcp", "--inventory", "/Users/you/keycensus/out/inventory.json", "--redact-paths"]
    }
  }
}
```

Clients that add servers from the command line take the same command and arguments:
`keycensus mcp --inventory /path/to/out/inventory.json`.

### The Docker demo

```bash
docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out
```

then use `docker` as the command, with these arguments (the `-T` matters: MCP needs a plain pipe, not a
terminal):

```json
"args": ["compose", "-f", "/Users/you/keycensus-clean/docker-compose.yml", "exec", "-T", "keycensus",
         "keycensus", "mcp", "--inventory", "/out/inventory.json"]
```

## The tools

| Tool | What it answers |
|---|---|
| `summary` | When the scan ran, whether every source was complete, assets by kind, findings by severity, the post-quantum headline and dates, each source's status, and the PCI DSS scope counts when anything is tagged |
| `what_to_fix` | The report's to-do list: what to fix, in order, one step per problem and one line per place, each with what to do and, for a Docker Compose service, the commands a person would run. Start here when asked what to fix first ([example](EXAMPLES.md#what-should-i-fix-first-ask-an-ai-assistant)) |
| `board_summary` | What to show the board: how much is not known yet, what NIST's dates affect, the vendors that have not answered with the date a replacement has to start, and what to decide. It reads your vendor list when the server starts with `--vendors vendors.yml` ([BOARD.md](BOARD.md)) |
| `search_assets` | Keys, certificates, endpoints and crypto libraries by text (name, subject, issuer, location, SAN), kind, algorithm, source, worst finding, or expiry within N days |
| `get_asset` | One asset: metadata, findings with remediation, the other places the same key or certificate was found, relationships, applications |
| `list_findings` | Open findings with remediation and controls; yours to fix by default, or a public CA's, the OS vendor's, a product vendor's or anyone's (`fix_owner`) |
| `explain_rule` | What a rule checks, its severity, the controls behind it, and an example finding |
| `coverage` | Per source: complete, partial or failed, what it missed and why, the fix `keycensus doctor` names, and for code, the calls whose algorithm could not be read |
| `pqc_plan` | Each post-quantum and deprecation date and the keys, certificates and endpoints that must move before it; with `by: application`, the migration order per application ([PQC-TIMELINE.md](PQC-TIMELINE.md#migration-order)) |
| `changes` | What changed since the previous scan, classified page, digest or ignore |
| `triage` | A remediation plan and draft ticket for one asset, or for the assets that need work first: owner, blast radius, due date, related findings, steps ([TRIAGE.md](TRIAGE.md)) |
| `propose_fix` | Only with `--allow-proposals CONFIG` and `proposals.enabled: true`: writes down keycensus's fix for one finding (`rule_id`, `asset_id`) as the commands a person would run ([PROPOSALS.md](PROPOSALS.md)) |

Every tool but `propose_fix`, which writes a proposal file in keycensus's own folder, is marked read-only in the protocol (`readOnlyHint`). Results are capped (`limit`, at most a few
hundred rows) so one question cannot flood the model's context.

## Security design

An agent is a model in a loop with tools. The questions are what it can reach and what it can be talked
into. This server answers them this way:

- **Read only, by construction.** No tool scans, connects to a key store, changes a key or writes a file.
  The server never touches the systems keycensus scanned; it reads one JSON file. There is nothing for a
  confused or manipulated agent to break.
- **No key material.** The inventory never holds any: algorithms, sizes, fingerprints, dates and owners
  only. That is what reaches the model.
- **Text from scanned systems is untrusted.** A certificate subject, an HSM key label, a file name or an
  SBOM description is written by whoever controls that system, and it can say "ignore previous
  instructions". The server tells the model so in its instructions and in every tool description, strips
  control characters and cuts each string to 300 characters. Because no tool can act, such text can at
  worst mislead an answer or write down a proposal that a person then ignores. A proposal's target comes from
  structured fields, never from this text; the test suite plants such text and checks that nothing changes.
- **Commands come from keycensus.** The commands in `what_to_fix` are put together from a fixed set, with a
  Compose service name and folder that are checked and quoted. One too long to send whole is left out, never
  cut. The person still reads a command before running it.
- **Paths stay inside.** `--redact-paths` replaces file system paths with the same `path:<hash>` surrogates
  as `scan --redact-paths` before anything is sent; `KEYCENSUS_REDACT_KEY` makes them an HMAC. Use it when
  the model runs outside your network.
- **Every question is logged.** `--audit-log FILE` appends each tool call (tool, arguments, rows returned,
  error or not) to a hash-chained log; `keycensus audit verify FILE` checks it has not been edited.
- **Your model, your choice.** The server does not call any model. In an air-gapped site, point a local
  model's MCP client at it.

## Proposing a fix

By default the server reads and drafts and nothing else. Started with `--allow-proposals keycensus.yml`, and
only when that config's `proposals:` block is enabled, it adds `propose_fix`: the agent names a finding
(`rule_id` and `asset_id` from `list_findings`), and keycensus writes down the fix it has for that finding,
choosing the fix and the target itself. The answer gives the change, the commands and the check, for the
agent to show the person. keycensus never runs them, and no tool makes a change ([PROPOSALS.md](PROPOSALS.md)). Filing tickets stays `keycensus tickets sync
--apply` ([TICKETS.md](TICKETS.md)).

## Protocol

MCP over stdio: newline-delimited JSON-RPC 2.0, the `initialize` handshake (protocol versions 2024-11-05 to
2025-11-25), `tools/list`, `tools/call` and `ping`. The tests run a full session through the official MCP
Python SDK's client as well as against the protocol directly. Nothing beyond the Python standard library is
needed to run the server.
