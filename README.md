# keycensus

[![CI](https://github.com/FlavioImbertDomingos/keycensus/actions/workflows/ci.yml/badge.svg)](https://github.com/FlavioImbertDomingos/keycensus/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/keycensus.svg)](https://pypi.org/project/keycensus/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CBOM: CycloneDX 1.6 / 1.7](https://img.shields.io/badge/CBOM-CycloneDX%201.6%20%2F%201.7-orange.svg)](docs/CBOM.md)

**A census of every cryptographic key, certificate and TLS endpoint you own — and what's wrong with them.**

<a href="https://flavioimbertdomingos.github.io/keycensus/3d/"><img width="960" alt="keycensus as four levels turning in 3D: 19 kinds of source on the ground, the inventory above them, then evidence and analysis (policy packs, the Chrome P-256 check, linking, observed use), and the outputs on top (CBOM, report, SARIF, metrics, diff, AI agent access over MCP)" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/keycensus-3d.gif" /></a>

<sub>Click the map to turn it yourself and open any stop ([docs/3d](docs/3d/index.html)).</sub>

One command scans your HSMs (PKCS#11, CipherTrust Manager, KeySafe 5, Atalla payment HSMs), Vault, AWS KMS, Azure Key Vault /
Managed HSM, Google Cloud KMS (one account, or every account, subscription and project in your organization),
Voltage, Microsoft AD CS, F5 BIG-IP and NetScaler load balancers, Kubernetes secrets and cert-manager,
keystores and SSH keys on disk, source code,
Certificate Transparency logs, TLS, LDAP and SSH endpoints and whole network ranges, and grades every asset
against
**PCI DSS v4.0**, **NIST SP 800-57 / 800-131A** and the **NIST IR 8547** post-quantum timeline.

It answers three questions, not one: **what do we have** — a standards-based CBOM (CycloneDX 1.6 or 1.7), an HTML
report a human can read, Prometheus metrics. **What just got worse** — every rescan is diffed and classified,
so a key that became exportable pages someone instead of waiting for an audit. **What breaks if this key is
revoked** — your SBOMs joined to the keys each application actually uses.

An AI agent can ask the same questions. `keycensus mcp` serves the inventory as read-only tools over the
Model Context Protocol, so any MCP client answers "what must move before 2030?" from your scan, not from
memory ([AI agents](#ai-agents-mcp)).

<img width="1100" alt="The keycensus HTML report for a sample estate: an executive summary in plain words (what to fix now, what to plan, what is already done, what was not checked), then the findings counted by severity" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/report.png" />

---

## Non-technical explanation

Imagine your school has hundreds of lockers, and every locker has a key. Some keys are in the
office safe, some are with teachers, some are taped under desks. Some locks are the good new kind,
some are the flimsy kind from 1995 that open with a paperclip. And nobody has a list.

**keycensus walks around, finds every key, and writes the list.** For each one it notes:
*what kind of lock it opens, how strong the lock is, how old the key is, where it's kept,
and whether it's the paperclip kind.* Then it hands you two things:

1. A **report** with the problems at the top — "this lock is the paperclip kind", "this key is
   8 years old", "this door pass expires next Tuesday".
2. The **list itself in a standard format** (a *CBOM*), so auditors and other tools can read it
   without asking you.

Why now? Two reasons. **PCI DSS 4.0** now *requires* the list (requirement 12.3.3, mandatory since
March 2025). And **quantum computers** will eventually open a whole category of today's locks
(RSA and elliptic-curve). NIST's final transition plan (IR 8547, October 2026) says those locks are
deprecated after 2030 and not allowed after 2035, and a US executive order gives federal systems until
2030 and 2031. You can't replace what you haven't counted. The dates and sources are in
[docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md).

---

## Try it in 3 minutes (no HSM, no AWS account, no Voltage licence)

Needs [Docker Desktop](https://www.docker.com/products/docker-desktop/) or Docker Engine + compose.

```bash
git clone https://github.com/FlavioImbertDomingos/keycensus.git
cd keycensus
docker compose up -d
```

Give it ~60 seconds (Vault boots, gets seeded, a SoftHSM token is created, a fake KMS is populated),
then open **http://localhost:9742/report.html**.

| What | Where |
|---|---|
| HTML report | http://localhost:9742/report.html |
| CBOM (CycloneDX 1.6 or 1.7) | http://localhost:9742/cbom.json |
| Raw inventory | http://localhost:9742/inventory.json |
| Prometheus metrics | http://localhost:9742/metrics |
| Vault UI (token `root`) | http://localhost:8200 |

Want charts and alerts too? `docker compose --profile monitoring up -d` adds Prometheus and Grafana
(http://localhost:3000, admin/admin) with a pre-built dashboard: findings, post-quantum readiness and the
PQC dates, whether each source scanned completely and what it missed, what changed in the last rescan,
payment HSMs (MFK per unit and whether the fleet agrees, stored keys that do not reconcile), certificate
expiry and key age per asset, and linked applications. A `source` filter narrows every panel.

### What the demo scans

Nothing is faked in the *code path* — only the *backends* are stand-ins:

| Source in demo | What it really is | Findings you'll see |
|---|---|---|
| `softhsm` | A real PKCS#11 token (SoftHSM) inside the container, seeded with 8 keys | 3DES key, RSA-1024, an extractable KEK, quantum-vulnerable RSA/EC |
| `vault` | A **real HashiCorp Vault** dev server with Transit keys + a PKI mount | exportable key, rotation off, short-lived cert, AES-128 |
| `fake-aws` | moto — an AWS API mock so faithful that real `boto3` doesn't notice | rotation disabled, disabled key, quantum-vulnerable signing keys |
| `voltage` | A mock inventory export in the canonical Voltage shape | rotation overdue (800 days), 3DES, software-only keys |
| `app-certs` | A folder of deliberately imperfect PEM files | expired cert, expiring-in-10-days, RSA-1024, orphan private key |
| `edges` | The mock's HTTPS port, scanned like any TLS endpoint | self-signed, expiring cert, classical key exchange (no X25519MLKEM768) |
| *applications* | Two CycloneDX SBOMs (`demo/sboms/`) plus a declared app, linked to the keys above via selectors, KMS grants and Vault policies | the Applications table, `unlinked-asset` findings for orphan keys |

### What the output looks like

```
$ docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out

assets:   45  (key=36, certificate=8, protocol=1)
sources:  6/6 ok
  - softhsm (pkcs11): 12 assets
  - vault (vault): 10 assets
  - fake-aws (aws-kms): 7 assets
  - voltage (voltage): 7 assets
  - app-certs (pem): 8 assets
  - edges (tls): 2 assets
findings: critical=1, high=5, medium=15, low=25, info=19

  [critical] legacy.batch — Certificate has EXPIRED
  [high    ] old.reporting — RSA-1024 is below the strong-cryptography minimum
  [high    ] legacy-pin-3des — 3DES is a broken or deprecated algorithm
  [high    ] batch-3des — 3DES is a broken or deprecated algorithm
  [medium  ] pan-fpe-legacy — Key is 800 days old, cryptoperiod is 365 days
  [medium  ] gateway.payments — Certificate expires in 10 days
  ...
```

Every finding says **what**, **why it matters**, **what to do**, and **which control** it maps to
(`PCI-DSS-4.0:3.7.4`, `NIST-IR-8547`, ...).

---

## Point it at your real estate

```bash
brew install flavioimbertdomingos/keycensus/keycensus    # or: pipx install "keycensus[all]", or a binary
keycensus init                                           # pick sources, write keycensus.yml, test, first scan
```

`init` asks which sources you run and the few settings each needs, never a secret (it asks which environment
variable holds it), tests every source with `doctor` and runs the first scan. Binaries for Linux and macOS,
the extras each source needs and the container are in [docs/INSTALL.md](docs/INSTALL.md). By hand:

```bash
cp config/keycensus.example.yml config/keycensus.yml     # describe your sources
cp .env.example .env                                     # secrets go here, never in YAML
keycensus scan -c config/keycensus.yml -o ./out
keycensus doctor -c config/keycensus.yml                 # what each source reached, and what to grant
```

If a source fails or comes back partial, `keycensus doctor` says which permission is missing and which file
in `deploy/` grants it. See [docs/DOCTOR.md](docs/DOCTOR.md).

```yaml
# config/keycensus.yml
policy: default
secrets:                       # where keycensus's own credentials come from (docs/SECRETS.md)
  vault:
    url: https://vault.example.com:8200
    auth: approle
    role_id_file: /etc/keycensus/role-id
    secret_id_file: /run/keycensus/secret-id.wrapped
    secret_id_wrapped: true
sources:
  - name: luna-payments
    type: pkcs11
    module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
    token_label: payments-partition
    pin_vault: secret/data/keycensus/luna-payments#pin   # from Vault, see docs/SECRETS.md
    hardware_backed: true
    fips_validated: true
  - name: vault-prod
    type: vault
    url: https://vault.example.com:8200
    token_env: VAULT_TOKEN
  - name: aws-org                 # every account in the AWS Organization, every enabled region
    type: aws-kms
    organization: true
    regions: all
  - name: azure-all               # every Key Vault and Managed HSM in every subscription
    type: azure-keyvault
    discover: true
  - name: gcp-all                 # every project you can see
    type: gcp-kms
    discover: true
  - name: ctm-prod
    type: ciphertrust
    url: https://ctm.example.com
    username: keycensus
    password_env: CTM_PASSWORD
  - name: voltage
    type: voltage
    file: /exports/voltage-keys.csv
  - name: atalla-auth-prod        # Atalla payment HSMs: MFK per unit, fleet consistency, AKB inventory
    type: atalla
    hsms: ["10.20.0.11:7000", "10.20.0.12:7000"]
    expect_mfk_check: 08D7B4
  - name: lb-dc1                  # F5 BIG-IP: certificates, keys, and the virtual servers that serve them
    type: f5-bigip
    url: https://bigip-dc1.example.com
    username: keycensus
    password_env: F5_PASSWORD
  - name: adc-dc1                 # NetScaler: certificate-key pairs and their SSL virtual servers
    type: netscaler
    url: https://adc-dc1.example.com
    username: keycensus
    password_env: NETSCALER_PASSWORD
  - name: corp-pki
    type: adcs
    ldap_url: ldaps://dc01.corp.example.com
    username: svc-keycensus@corp.example.com
    password_env: ADCS_LDAP_PASSWORD
    exports: [/exports/corp-issuing-ca1.csv]
  - name: app-certs               # PEM/DER, PKCS#12, JKS/JCEKS, SSH keys and certificates
    type: files
    paths: [/etc/ssl/app, /opt/kafka/config, /etc/ssh]
    keystore_passwords: [{password_env: KAFKA_KEYSTORE_PASSWORD}]
  - name: edges
    type: tls
    endpoints: ["api.example.com:443", "ldap://dc01.corp.example.com"]   # ldap:// = StartTLS on 389
  - name: dc-east                 # find TLS, LDAP (StartTLS and LDAPS) and SSH endpoints nobody listed
    type: network
    cidrs: [10.20.0.0/22]
  - name: prod-cluster            # TLS and Opaque secrets, cert-manager Certificates, who mounts each
    type: kubernetes
    context: prod
  - name: public-certs            # every public certificate CT logs hold for your domains
    type: ct
    domains: [example.com]
    expected_issuers: ["Let's Encrypt", "DigiCert"]
  - name: payments-repo           # hard-coded keys and crypto API calls
    type: code
    paths: [/src/payments-api]

# Optional: join your SBOMs to the keys each application uses (see below).
applications:
  - sbom: sboms/payments-api.cdx.json      # CycloneDX or SPDX 2.2/2.3 JSON
    owner: payments-team
    uses:
      - {source: luna-payments, name: "pan-*"}
      - {principal: "arn:aws:iam::*:role/payments-api*"}
```

Then either run it on a schedule (`keycensus scan ... --fail-on high` in CI / cron) or leave it
running (`keycensus serve -c ... --interval 6h`) and point Prometheus at `:9742/metrics`.

**Read-only, always.** Every collector uses list/describe/read calls only. The PKCS#11 collector
never reads key values, only public attributes. Least-privilege policies for every source are in
[`deploy/`](deploy/README.md) and [docs/PERMISSIONS.md](docs/PERMISSIONS.md).

**Safe to leave running.** `serve` needs a token or a sign-in through your identity provider (OIDC)
for the report and CBOM, can serve HTTPS, and with `audit:` and `signing:` keeps a hash-chained log of
who read what and signs every scan, with an RFC 3161 timestamp, so an assessor can verify it was not
changed and when it existed. Credentials can come from Vault, AWS Secrets Manager, Azure Key Vault or
GCP Secret Manager. See [SECURITY.md](SECURITY.md).

---

## What it checks

<img width="1100" alt="Findings in the report, ranked by severity: an expired certificate, an endpoint that still accepts TLS 1.0, 3DES in an HSM and in code, AES in ECB mode, RSA-1024, each with the asset, the source and the PCI DSS or NIST control" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/findings.png" />

| Rule | Default | Control |
|---|---|---|
| Broken / deprecated algorithm (DES, 3DES, RC4) | high | PCI 3.5.1, 3.7.5; NIST 800-131A |
| Key size below "strong cryptography" (RSA<2048, ECC<224, AES<128) | high | PCI 3.7.1 |
| Certificate signed with SHA-1 / MD5 | high | PCI 4.2.1 |
| Key older than its cryptoperiod | medium | PCI 3.7.4; NIST 800-57 |
| Automatic rotation available but off | low | PCI 3.7.4 |
| Certificate expired / expiring (7d, 30d) | critical / high / medium | PCI 4.2.1 |
| Key exportable / extractable | medium | PCI 3.7.3, 3.6.1 |
| Key in software, not an HSM | low | PCI 3.6.1; FIPS 140-3 |
| Quantum-vulnerable **encryption** key (harvest-now-decrypt-later) | medium | NIST IR 8547; EO 14412; PCI 12.3.3 |
| Quantum-vulnerable signing key | low | NIST IR 8547; EO 14412; PCI 12.3.3 |
| AES-128 / AES-192 (margin note; NIST keeps both) | info | none |
| TLS < 1.2 accepted, weak cipher suite, no forward secrecy | high / high / low | PCI 4.2.1, 12.3.3 |
| TLS 1.3 / SSH key exchange is classical (x25519, P-256, curve25519-sha256) | medium | NIST IR 8547; EO 14412; PCI 12.3.3 |
| TLS 1.3 / SSH key exchange is hybrid (X25519MLKEM768, mlkem768x25519-sha256): allowed, but temporary | info | NIST IR 8547 |
| SSH server offers SHA-1, DSA, CBC, RC4, 3DES or MD5 algorithms | high | NIST 800-131A; PCI 12.3.3 |
| No creation date (cryptoperiod unknowable) | info | PCI 12.3.3, 3.6.1.1 |
| AD CS CA publishes a template that allows weak keys | medium | PCI 3.7.1; NIST 800-131A |
| Private key or keystore committed to a source tree | critical | PCI 3.6.1, 3.7.3 |
| Code calls MD5 or SHA-1 / uses ECB mode (incl. Java's `Cipher.getInstance("AES")`) | medium / high | NIST 800-131A; PCI 3.5.1 |
| Keystore is JKS/JCEKS, legacy PKCS#12 (RC2, 3DES, SHA-1 MAC), or opens with no password or `changeit` | medium | PCI 3.6.1, 3.7.3 |
| Public certificate in CT logs from a CA not in `expected_issuers` | high | PCI 4.2.1, 4.2.1.1 |
| LDAP server on 389 refuses StartTLS | medium | PCI 4.2.1, 12.3.3 |
| cert-manager reuses the private key at every renewal (`rotationPolicy: Never`) | low | PCI 3.7.4; NIST 800-57 |
| Certificate chains to a P-256 CA key that Chrome stops trusting on 2027-03-15 | high, then critical | PCI 4.2.1, 12.3.3 |
| The same private key in more than one place (hosts, keystores, secrets, code) | medium | PCI 3.6.1.4 |
| Payment HSMs in one fleet on different MFKs, or an MFK that is not the ceremony record's | critical | PCI 3.6.1 |
| A stored AKB that does not open on an HSM, or opens to a different key than recorded | high | PCI 3.6.1, 3.7.5 |
| Private key file every account on the host can read | high | PCI 3.6.1.3, 3.6.1.2 |
| Private key with no passphrase in a home directory or git working tree, where any tool or AI agent running as that user can use it | medium | PCI 3.6.1.2 |

All thresholds and severities live in one YAML: [`keycensus/data/default-policy.yml`](keycensus/data/default-policy.yml).
Copy it, change the numbers, pass `--policy`. Full list: [docs/POLICY.md](docs/POLICY.md).

---

## Outputs

| Format | For | Notes |
|---|---|---|
| `cbom.json` | Auditors, Dependency-Track, PQC migration tools | CycloneDX 1.6, or 1.7 with Cryptography Registry names; `cryptographic-asset` components; findings as `vulnerabilities`; **schema-validated in CI** |
| `report.html` | Humans | Self-contained, printable, filterable. Opens with an executive summary in plain words: what to fix now, what to plan, what is done, what was not checked. The share of quantum-vulnerable keys and certificates, and what must move before each date in [docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md), follow under "Post-quantum readiness" |
| `inventory.json` | Scripts | Everything, including raw source fields; the executive summary as `executive` |
| `inventory.csv` | Spreadsheets, GRC uploads | One row per asset with findings column |
| `keycensus.sarif` | GitHub code scanning, other SARIF tools | With `-f sarif`: findings in SARIF 2.1.0; code findings at file and line, so they show on the pull request ([docs/SARIF.md](docs/SARIF.md)) |
| `/metrics` | Prometheus | Findings by severity/rule/source, key age, cert expiry, quantum class, assets due before each PQC date, **and change counters** |
| `diff.json` / `diff.md` | Change review, CI gates | With `--baseline previous/inventory.json`: assets added / removed / changed, findings new / resolved, sources broken |
| `changes.json` | Alerting | Each change classified into a kind with an urgency: what should page, what waits for the weekly digest |
| `manifest.json` + `.sig` + `.mldsa.sig` (+ `.tsr`) | Assessors, evidence | With `signing:`: the SHA-256 of every output, an Ed25519 and an ML-DSA-65 (post-quantum) signature over them, and with `signing.timestamp` an RFC 3161 timestamp on the signature; `keycensus verify` checks them |
| `audit.jsonl` | Security, assessors | With `audit:`: every scan, config change, report read (by token name), refused request and webhook, hash-chained |
| Applications (in all of the above) | Incident response, ownership | `applications:` + SBOMs → which app uses which key; CBOM gets `application` components with `dependsOn` → keys; `unlinked-asset` findings for orphans |
| `keycensus mcp` | AI agents (any MCP client) | Eight read-only tools over the inventory: summary, search, one asset, findings, a rule explained, coverage, the post-quantum plan, changes ([docs/MCP.md](docs/MCP.md)) |
| Observed use (in all of the above) | Least privilege, retiring keys | `usage:` + CloudTrail, Vault audit, Key Vault `AuditEvent` or Google Cloud Audit Logs → who called each key, apart from who may; `key-not-used` findings |

```bash
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-new high   # exit 3 on new high+ findings
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-page       # exit 5 if the estate got worse
keycensus keygen --out keycensus-signing && keycensus verify out --public-key keycensus-signing.pub.pem   # signed scans
keycensus scan --offline -c keycensus.yml -o out --redact-paths                            # air-gapped host, paths hidden
keycensus mcp --inventory out/inventory.json                                                # read-only tools for an AI agent (MCP)
keycensus audit verify /var/log/keycensus/audit.jsonl                                       # check the audit chain
keycensus diff last/inventory.json out/inventory.json -f markdown                           # or text / json
keycensus link -c keycensus.yml -i out/inventory.json --sbom sboms/payments-api.cdx.json -o out   # SBOM ↔ CBOM
keycensus usage -i out/inventory.json --log cloudtrail:logs/cloudtrail/ -o out                 # who actually used each key
keycensus upload dtrack --url https://dtrack.corp --project hsm-estate --version 2026-09-02 --cbom out/cbom.json
helm install keycensus ./helm/keycensus -f my-values.yaml                                    # Deployment and/or CronJob
```

---

## Add a source

A collector is one Python class:

```python
class MyKmsCollector(Collector):
    type_name = "my-kms"
    def collect(self) -> list[CryptoAsset]:
        return [self.asset(kind="key", name="...", native_id="...", algorithm="AES", key_size=256, ...)]
```

Register it in `keycensus/collectors/__init__.py`, done. Entrust nShield, Utimaco, YubiHSM and
CloudHSM already work through the PKCS#11 collector. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
has the walkthrough.

---

## Who uses this key

<img width="1233" alt="Who uses this key: inferred evidence from key stores, AD CS and Kubernetes, declared evidence from SBOMs, observed use from audit logs, the join, and what comes out" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/who-uses-this-key.png" />

The question an incident actually starts with is not *is this key weak* — it is *if I revoke this key right
now, what stops working?* keycensus answers it from two kinds of evidence.

**Inferred**, from the key store itself: AWS KMS grants and key-policy principals, GCP IAM bindings, Azure
role assignments and access policies, Vault ACL policies granting `transit/<op>/<key>`, CipherTrust
application and owner, the account that enrolled for an AD CS certificate, the pods and ingresses that mount a
Kubernetes secret, the F5 and NetScaler virtual servers that serve a certificate, the owner in an Atalla key
inventory. Ten of the nineteen collectors can do this; PKCS#11, files, TLS, SSH, network discovery,
Certificate Transparency, code, Voltage and KeySafe 5 have no notion of a consumer, so those keys are declared
instead.

**Declared**, from your SBOMs — CycloneDX or SPDX 2.2/2.3 JSON:

```yaml
applications:
  - sbom: sboms/payments-api.cdx.json      # or payments-api.spdx.json
    owner: payments-team
    uses:
      - {source: luna-payments, name: "pan-*"}
      - {principal: "arn:aws:iam::*:role/payments-api*"}
```

```
$ keycensus link -c keycensus.yml -i out/inventory.json -o out

  payments-api                       14 assets     2 findings  worst high
  auth-service                        6 assets     0 findings  worst -
  batch-reporting                     3 assets     1 findings  worst medium

4 asset(s) not linked to any application
```

Those four unlinked assets are the interesting line: a key nothing claims is either dead weight or a blast
radius nobody has mapped. The CBOM gets `application` components with `dependsOn` edges to the keys, so
CycloneDX tools, Dependency-Track 5.1 and later among them, can show the graph.

**Read it honestly.** These are *authorisations*, not observed use — a principal that may use a key is listed
whether or not it ever did. That is what least-privilege review wants, and it is not telemetry. For who
actually called a key, point keycensus at the key store's audit log (CloudTrail, the Vault audit device, Key
Vault `AuditEvent`, Google Cloud Audit Logs): each key then reports its callers, operations and last call in
the log's window, and the authorised consumers that never called it ([docs/OBSERVED-USE.md](docs/OBSERVED-USE.md)). Scope also
differs by platform: AWS, GCP and Vault authorize per key; **Azure authorizes per vault**, so every asset in a
vault carries the same consumer list. Details: [docs/LINKING.md](docs/LINKING.md).

<img width="1100" alt="Observed use in the report: CloudTrail and Vault audit logs with their windows, each key's callers with operations, refused calls, last call and whether the key store authorises them, and the authorised consumers that never called" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/observed-use.png" />

## Alerting on change, not just on state

A finding tells you the estate is bad. It cannot tell you the estate *got* bad an hour ago — and that
is the alert someone actually needs. Every scan is diffed against the previous one and each change is
classified into a **kind** with an **urgency**:

```
$ keycensus changes before/inventory.json out/inventory.json

PAGE (4):
  [asset-removed] luna/legacy-tde is gone and was active at the last scan
      why: A key or certificate that existed in the last scan is gone. Either it was deleted, or the
           source stopped reporting it -- both are worth knowing within minutes.
  [key-became-exportable] luna/payments-kek can now be exported
      why: Private material that could not leave the module now can. This is the attribute an
           attacker changes before exfiltrating a key, and it is rarely changed on purpose.
  [rotation-disabled] luna/payments-kek rotation DISABLED
  [source-broken] source vault is failing: connection refused

DIGEST (2):
  [asset-added] aws/new-cmk appeared (AES-256)
  [consumer-added] aws/payments-cmk: new consumer(s) role/analytics
```

`serve` exports it as `keycensus_change_total{kind,urgency,source}`, six alert rules ship in
`prometheus/alerts/`, and a webhook posts the page-worthy ones to Slack or Teams for teams without
Prometheus. Urgency is re-mappable per estate (`changes.urgency` in the config), and
`keycensus changes --kinds` prints the whole vocabulary. Details: **[docs/ALERTING.md](docs/ALERTING.md)**.

## Documentation

- [docs/COLLECTORS.md](docs/COLLECTORS.md) — every source type, its options, and the permissions it needs
- [docs/LINKING.md](docs/LINKING.md) — SBOM ↔ CBOM linking: which application uses which key, blast radius, orphan keys
- [docs/DIFF.md](docs/DIFF.md) — diff mode: what changed since the last scan, and how to gate CI on it
- [docs/ALERTING.md](docs/ALERTING.md) — alerting on **change**: urgency, `keycensus_change_total`, the shipped rules, webhooks
- [docs/INTEGRATION-TESTS.md](docs/INTEGRATION-TESTS.md) — live tests against real Azure / GCP accounts via OIDC (harness ready, not yet run)
- [docs/QUALIFICATION.md](docs/QUALIFICATION.md) — what each collector was tested against, and its known limits
- [docs/DOCTOR.md](docs/DOCTOR.md) — `keycensus doctor`: what each source reached, what it missed, and the grant that fixes it
- [docs/MCP.md](docs/MCP.md) — `keycensus mcp`: the inventory as read-only tools for an AI agent (any MCP client), and how it handles untrusted text
- [docs/SECRETS.md](docs/SECRETS.md) — keycensus's own credentials from Vault (AppRole, Kubernetes, Agent), cloud secret stores, files or env vars, never the config file
- [docs/OFFLINE.md](docs/OFFLINE.md) — air-gapped scans: `--offline`, the strace proof in CI, `--redact-paths`, carrying a signed result out
- [docs/IDENTITY.md](docs/IDENTITY.md) — the same certificate or key in several places as one asset, and how assets relate
- [docs/OBSERVED-USE.md](docs/OBSERVED-USE.md) — who actually called each key, from CloudTrail, Vault, Key Vault and Google Cloud audit logs
- [docs/SARIF.md](docs/SARIF.md) — findings as SARIF 2.1.0 for GitHub code scanning
- [docs/INSTALL.md](docs/INSTALL.md) — binaries, Homebrew, pipx and extras, `keycensus init`
- [docs/3d/index.html](docs/3d/index.html) — an interactive 3D map of keycensus: every source, the inventory, the evidence and analysis layer and the outputs, each linked to its page (open it in a browser, or with GitHub Pages at `/keycensus/3d/`)
- [docs/CHROME-P256.md](docs/CHROME-P256.md) — which certificates Chrome stops trusting on 2027-03-15 because a CA in their chain has a P-256 key
- [docs/ROADMAP.md](docs/ROADMAP.md) — what comes next, with stages and acceptance criteria
- [docs/DEPENDENCY-TRACK.md](docs/DEPENDENCY-TRACK.md) — pushing the CBOM into OWASP Dependency-Track
- [helm/keycensus/README.md](helm/keycensus/README.md) — the Helm chart (serve Deployment and/or scan CronJob)
- [docs/POLICY.md](docs/POLICY.md) — every rule, how it decides, how to tune it
- [docs/CBOM.md](docs/CBOM.md) — how assets map to CycloneDX, and how to load the CBOM elsewhere
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md) — the PCI DSS / NIST controls and what evidence keycensus gives you
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md) and [deploy/](deploy/README.md) — least privilege per source, secret stores, `serve` tokens
- [docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md) — the post-quantum dates (FIPS 203-205, PCI 12.3.3, G7, EO 14412, IR 8547 final) and what keycensus gives you for each
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — design, data model, adding collectors and rules
- [docs/FAQ.md](docs/FAQ.md)
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

## Status & honesty

Every collector's test stage, what it was tested against and its known limits are in
[docs/QUALIFICATION.md](docs/QUALIFICATION.md). In short:

- Integration-tested against real implementations: PKCS#11 (SoftHSM), Vault (in the compose smoke test),
  AWS KMS and Organizations (moto, the AWS emulator), files and keystores (`openssl`, `keytool`,
  `ssh-keygen`), TLS and StartTLS (OpenSSL 3.5, Go, OpenLDAP), SSH (OpenSSH 9.6), Certificate Transparency
  (Cert Spotter), Kubernetes (kind with cert-manager), and code scanning (a sample repository that compiles
  in five languages).
- Mock-tested only, not yet run against the real thing: Azure Key Vault, Google Cloud KMS, CipherTrust
  Manager, KeySafe 5, AD CS, F5 BIG-IP, NetScaler, Atalla (against the atalla-hsm-toolkit's mock), and
  cloud organization discovery. A redacted real response for any
  of these is the most useful issue you can open.
- Voltage SecureData has no public inventory API; the `voltage` collector reads an export.
- A scan that could not look never reports a key as removed or a finding as resolved: failed and partly
  scanned sources are shown as such, and what they missed is carried forward as not observed.
- keycensus never states a FIPS 140 level it cannot back with a CMVP certificate number.
- Control text is paraphrased. keycensus is evidence for *your* assessment, not a QSA.
- Cryptoperiod defaults are opinions (365 d symmetric, 730 d asymmetric). Change them.

## AI agents (MCP)

<img width="1233" alt="An AI agent reads the inventory: the agent asks which keys must move before the 2030 post-quantum key-establishment date, calls the pqc_plan tool of keycensus mcp, and answers from the inventory.json result; eight read-only tools; guardrails for untrusted text, path redaction, no key material and a hash-chained audit log; triage plans and actions after approval are next on the roadmap" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/ai-agent-mcp.png" />

`keycensus mcp` lets an AI agent read what a scan found. It speaks the Model Context Protocol over stdio,
so a desktop assistant, a coding agent or your own agent framework starts it as a local server and calls
its tools. The tool call in the picture is real: it is what the server returned for the sample estate.

```bash
keycensus mcp --inventory out/inventory.json --redact-paths --audit-log mcp-audit.jsonl
```

```json
{
  "mcpServers": {
    "keycensus": {
      "command": "keycensus",
      "args": ["mcp", "--inventory", "/path/to/out/inventory.json", "--redact-paths"]
    }
  }
}
```

Every tool is read-only: none scans, connects to a source or changes anything, so the agent can only report
what the scanner already found. Text copied from scanned systems (certificate subjects, key labels) is
marked as untrusted, stripped of control characters and cut to 300 characters, because a certificate
subject is a place an attacker can write instructions. The inventory holds no key material. Triage plans
and actions after approval come next, each with its own guardrails
([docs/ROADMAP.md](docs/ROADMAP.md#ai-agent)). Details: **[docs/MCP.md](docs/MCP.md)**.

## Roadmap

[docs/ROADMAP.md](docs/ROADMAP.md) lists what comes next, in order, with the stage each item has reached
(planned, implemented, integration-tested, field-validated) and the acceptance criterion it must meet.
What already shipped is in [CHANGELOG.md](CHANGELOG.md).

0.12.0 made results trustworthy: scan completeness, coverage per source, a finding lifecycle an outage
cannot close, and evidence-based FIPS claims. 0.13.0 adds CycloneDX 1.7 output with algorithm names from
the CycloneDX Cryptography Registry. 0.14.0 adds `keycensus doctor` and breaks down coverage for Vault,
PKCS#11, AD CS, CipherTrust and KeySafe 5. 0.15.0 adds a Dependency-Track round-trip in CI, and 0.16.0
runs the Kubernetes collector against kind with cert-manager. 0.17.0 makes the policy a versioned pack that
every scan and finding records. 0.18.0 treats the same certificate or key pair seen in several places as one
asset, and links certificates to their keys and issuers. 0.19.0 reads the key stores' audit logs to show who
actually used each key, next to who may. 0.20.0 adds SARIF output for GitHub code scanning and tests the
audit-log reader against a real Vault in CI. 0.21.0 adds `keycensus init`, PyPI, Homebrew and single-file
binaries. 0.22.0 finds the certificates Chrome stops trusting on 2027-03-15 because a CA key in their chain is
P-256. Next come owners from a CMDB export and a link helper in the report, then the agent and central server, the web
UI with roles and risk exceptions, and Jira and ServiceNow tickets.

Thanks to [Jitendra Bhargude](https://www.linkedin.com/in/jitendrabhargude/) for suggesting alerting on
change (0.4.0).

Sister project: [luna-exporter](https://github.com/FlavioImbertDomingos/luna-exporter) — Prometheus
monitoring for Thales Luna appliances.

## License

Apache-2.0. Not affiliated with Thales, OpenText, HashiCorp, AWS or Microsoft.
