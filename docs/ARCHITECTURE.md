# Architecture

```
 config.yml ──► scanner.scan()
                  │  builds one Collector per source, runs them in a thread pool
                  ▼
        ┌── collectors/ ───────────────────────────────────────────┐
        │ pkcs11  vault  aws_kms  azure_keyvault  gcp_kms          │   each returns list[CryptoAsset]
        │ ciphertrust  keysafe5  voltage  adcs  atalla  f5         │   (+ coverage: what it reached,
        │ netscaler  kubernetes  pem_files  code  ct               │    what it skipped and why)
        │ tls_endpoint  ssh_endpoint  network                      │
        └──────────────────────────────────────────────────────────┘
                  │
                  ▼
            model.Inventory  (sources + assets)
                  │
                  ▼
        analysis/policy.evaluate()  ──► list[Finding]      (rules × assets, thresholds from policy YAML)
        analysis/strength.assess()  ──► classical bits, quantum class, NIST level
        identity                    ──► one key or certificate seen in several places
        linking.apply()             ──► applications from `applications:` and SBOMs, `unlinked-asset`
        cmdb.apply()                ──► applications and owners from a ServiceNow export
        usage                       ──► observed use from audit logs
        analysis/executive          ──► quantum share + what is due before each PQC date
        analysis/pci_scope          ──► the PCI DSS 4.2.1.1 and 12.3.3 inventories
                  │
                  ▼
        exporters/  json · csv · cbom (CycloneDX 1.6 / 1.7) · sarif · html_report · prometheus
                  │
                  ▼
        read the saved inventory:  diff / changes (what changed) · triage (plans) · pqc-plan (order)
                                   tickets (Jira, ServiceNow, CSV, OSCAL) · mcp (read-only tools for an
                                   AI agent) · upload dtrack
        cli.py, doctor.py (the grant or option that fixes each source), serve.py (rescan loop + HTTP)
```

## The one model everything speaks

`CryptoAsset` (in `model.py`) is deliberately flat and vendor-neutral: source, kind
(key / certificate / protocol), canonical algorithm name, size/curve, key type, purposes,
created / last_rotated / expires, state, rotation_enabled, exportable, hardware_backed,
fips_validated, plus certificate-only and protocol-only fields, `tags`, and a free-form `extra`
dict for source specifics. Its `id` is a stable hash of `source|kind|native_id`, so ids survive
re-scans and CBOMs can be diffed.

Collectors *only* build assets. Rules *only* read assets. Exporters *only* read the inventory.
Nothing else crosses those lines — that's what makes each part independently replaceable and
testable.

## Design decisions

**Canonical algorithm names, not vendor strings.** `aes256-gcm96` (Vault), `SYMMETRIC_DEFAULT`
(KMS), `CKK_AES` (PKCS#11), `FF1-AES-256` (Voltage) all become `algorithm: AES, key_size: 256`.
Rules and the CBOM never see vendor spellings; the original is kept in `extra`.

**Findings are data, not log lines.** Each carries rule id, severity, what/why/how-to-fix, and
control ids. That lets the same finding become an HTML row, a CBOM vulnerability, a CSV cell and
a Prometheus label without re-deriving anything.

**Policy is YAML, rules are code.** Thresholds and severities change per organisation; the logic
of "what is a weak key" doesn't. Rules are tiny generator functions; adding one is ~10 lines.

**One bad source doesn't spoil the scan.** `Collector.run()` catches everything, records the
error on the `SourceResult`, and the report shows the failure prominently (a missing source is
an inventory gap, which is itself a PCI 12.3.3 issue).

**Read-only by construction.** No collector has a code path that writes to a source. The
PKCS#11 collector reads attributes, never values.

**Real backends in the demo wherever possible.** SoftHSM is real PKCS#11; Vault is real Vault;
moto is close enough that boto3 code is unmodified. Only Voltage is mocked, because there is
nothing public to be faithful to. AD CS is not in the demo: it needs a domain controller, so its
tests use ldap3's in-memory directory and `certutil`-shaped CSVs instead.

**Keypair halves are one key.** The public half of a PKCS#11 key pair is exported as an asset
(it exists) but skipped by rules when the private half is present, so RSA-1024 is one finding,
not two.

## Adding a rule

```python
# keycensus/analysis/policy.py
def rule_shared_label(p: Policy, a: CryptoAsset):
    if a.kind == KIND_KEY and a.name.lower() in {"test", "temp", "key1"}:
        yield _f(p, "suspicious-label", a, "Key has a placeholder name",
                 f"{a.name} in {a.source}", "Name keys by purpose and owner.",
                 ["PCI-DSS-4.0:12.3.3"], default_sev="info")

RULES["suspicious-label"] = rule_shared_label
```

Then add `suspicious-label: {enabled: true, severity: info}` to `data/default-policy.yml`, a test
in `tests/test_policy.py`, and a row in `docs/POLICY.md`.

## Adding a collector

See the bottom of [COLLECTORS.md](COLLECTORS.md). Subclass `Collector`, implement `collect()`,
register in `collectors/__init__.py`, mock the SDK in a test.

## Adding an exporter

A function `render(inv: Inventory) -> str`, registered in `exporters/__init__.py::FORMATS`
with a default filename. The serve loop picks up new formats automatically if you add them to
`serve._rescan_loop`.

## Repository map

| Path | What |
|---|---|
| `keycensus/model.py` | CryptoAsset, Finding, SourceResult, Inventory |
| `keycensus/config.py` | YAML loading, secret resolution (`*_env`, `*_file`) |
| `keycensus/collectors/` | one module per source type (`code.py` also reads CODEOWNERS and `keycensus:ignore` reasons; `code_analysis.py` tells code from strings and comments and follows constants and wrappers for it, [CODE-ANALYSIS.md](CODE-ANALYSIS.md)) + `x509util.py` shared cert parsing, `tls_groups.py` (TLS 1.3 key exchange probe: hand-built ClientHello, ServerHello parsing), `ssh_probe.py` (SSH banner and KEXINIT), `starttls.py` (LDAP StartTLS upgrade) and `keyfiles.py` (PEM, DER, PKCS#12, JKS/JCEKS and OpenSSH parsing, shared by `files`, `kubernetes` and `code`) |
| `keycensus/analysis/strength.py` | security strength & quantum classification tables |
| `keycensus/analysis/policy.py` | rules engine + policy loading/merging |
| `keycensus/analysis/controls.py` | control catalogue (PCI, NIST) |
| `keycensus/analysis/copies.py` | `private-key-copied`: one private key in several places |
| `keycensus/analysis/chrome_p256.py` | The P-256 CA distrust by Windows, Chrome, Edge, Firefox and Apple: the CCADB-derived list with each root program's trust (`data/chrome-p256-cas.json`), the chain walk and the dates per client |
| `keycensus/analysis/brief.py` | the executive summary in plain words, from the figures below |
| `keycensus/analysis/executive.py` | executive summary: quantum-vulnerable share and milestones from docs/PQC-TIMELINE.md |
| `keycensus/exporters/` | json, csv, cbom, sarif, html_report (+ `templates/report.html`), prometheus |
| `keycensus/analysis/fix_owner.py` | whose fix each finding is: yours, a public CA's, the OS vendor's or a product vendor's |
| `keycensus/analysis/migration.py` | `keycensus pqc-plan`: applications in post-quantum migration order by Mosca's X + Y > Z |
| `keycensus/merge.py` | `keycensus merge`: several `inventory.json` files reloaded in full as one inventory, sources renamed `<part>: <source>`, policy applied again ([DIFF.md](DIFF.md#several-scans-in-one-report)) |
| `keycensus/proposals.py` | `keycensus proposals` and the MCP `propose_fix` tool: fixes for a person to make, built from a finding's structured fields, as the commands to run and the one to check; keycensus never runs them ([PROPOSALS.md](PROPOSALS.md)) |
| `keycensus/tickets.py` | `keycensus tickets`: one Jira or ServiceNow ticket per finding, closed after a complete scan; CSV and OSCAL POA&M exports |
| `keycensus/linking.py` | applications from `applications:` and SBOMs, `used_by` matching, `unlinked-asset`, the report's link helper entries |
| `keycensus/cmdb.py` | owners from a ServiceNow CMDB export: matched by hostname, cloud account or tag; ambiguous matches listed, never picked |
| `keycensus/analysis/pci_scope.py` | the PCI DSS scope section: in-scope keys and certificates (4.2.1.1), protocols and algorithms (12.3.3), untagged endpoints |
| `keycensus/diff.py`, `keycensus/changes.py` | what changed between two scans, and how urgent each change is |
| `keycensus/notify.py` | Slack and Teams webhooks for page-worthy changes |
| `keycensus/dtrack.py` | `keycensus upload dtrack`: the CBOM to OWASP Dependency-Track |
| `keycensus/registry.py` | algorithm names from the CycloneDX Cryptography Registry (CBOM 1.7) |
| `keycensus/doctor.py` | `keycensus doctor`: what each source reached, what it could not, and the grant or option that fixes it |
| `keycensus/identity.py` | the same certificate or key in several places as one asset; relationships |
| `keycensus/usage.py` | observed use: CloudTrail, Vault audit, Key Vault and Cloud Audit Logs readers |
| `keycensus/init.py` | `keycensus init`: questions per source type, environment detection, the config it writes |
| `keycensus/scanner.py` | orchestration |
| `keycensus/secrets.py` | secret references: env, file, Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager |
| `keycensus/audit.py` | hash-chained JSON lines audit log and its verifier |
| `keycensus/signing.py` | signed scan manifests, Ed25519 and ML-DSA-65: keygen, sign, verify |
| `keycensus/offline.py` | `scan --offline`: which sources may run, and the guard that refuses IP connections and DNS |
| `keycensus/redact.py` | `--redact-paths`: path surrogates in every output file |
| `keycensus/triage.py` | `keycensus triage` and the MCP `triage` tool: owner, blast radius, due date, steps and a draft ticket per asset, from inventory.json alone |
| `keycensus/mcp_server.py` | `keycensus mcp`: the inventory as read-only MCP tools for an AI agent, over stdio |
| `keycensus/timestamp.py` | RFC 3161 timestamp requests and verification (TSTInfo, CMS signature, TSA chain) |
| `keycensus/oidc.py` | OpenID Connect for `serve`: discovery, JWKS, JWT checks, code + PKCE login, signed sessions |
| `keycensus/serve.py` | long-running mode: token auth, TLS, audit, signed manifests per rescan |
| `keycensus/records.py` | people's decisions: owners, due dates, retirements, risk exceptions, annual reviews; every permission check, and the state rebuilt from events ([WEB-UI.md](WEB-UI.md)) |
| `keycensus/ui.py` | the web UI's pages and forms under `/ui/`, served by `serve` ([WEB-UI.md](WEB-UI.md)) |
| `keycensus/agent.py` | `keycensus agent`: runs one zone's sources, signs the result, spools it and pushes it out to the server ([AGENT-SERVER.md](AGENT-SERVER.md)) |
| `keycensus/agent_server.py` | the server's side: agent registration, the checks on each pushed result, the SQLite store, and the push endpoint; `serve` merges the results ([AGENT-SERVER.md](AGENT-SERVER.md)) |
| `keycensus/cli.py` | click CLI |
| `demo/` | seed scripts (SoftHSM, Vault, KMS), demo cert generator, container entrypoint |
| `mock-voltage/` | Flask mock of a Voltage export + an HTTPS port |
| `tests/` | pytest; `fixtures/` holds the vendored CycloneDX schemas |
| `deploy/` | least-privilege kits: AWS, Azure, GCP, Vault, AD |
| `docs/3d/index.html` | the interactive 3D map of the pipeline (three.js, no build step; `#capture` renders the frames of the README animation) |
| `packaging/` | PyInstaller build, the first-run smoke test, the Homebrew formula generator, the Chrome P-256 list builder, the README image builder (`readme/make_images.py`) |
| `prometheus/`, `grafana/` | optional monitoring profile |
