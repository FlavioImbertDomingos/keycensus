# keycensus

[![CI](https://github.com/FlavioImbertDomingos/keycensus/actions/workflows/ci.yml/badge.svg)](https://github.com/FlavioImbertDomingos/keycensus/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/keycensus.svg)](https://pypi.org/project/keycensus/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CBOM: CycloneDX 1.6 / 1.7](https://img.shields.io/badge/CBOM-CycloneDX%201.6%20%2F%201.7-orange.svg)](docs/CBOM.md)

Cryptographic inventory for the whole estate: every key, certificate and TLS endpoint you run, where it
lives, who uses it, and what is wrong with it.

keycensus reads your HSMs, key managers, cloud KMS, PKI, load balancers, Kubernetes, files, code and
network endpoints. It grades every asset against PCI DSS 4.0.1, NIST SP 800-57 and 800-131A and the NIST IR
8547 post-quantum timeline, and writes the result as a CycloneDX CBOM, an HTML report, Prometheus metrics
and SARIF. It only reads: no collector changes a key store, and no key material leaves it.

<a href="https://flavioimbertdomingos.github.io/keycensus/3d/"><img width="960" alt="keycensus as four levels turning in 3D: 31 kinds of source on the ground, the inventory above them, then evidence and analysis (policy packs, the P-256 CA check, linking, observed use, PCI DSS scope), and the outputs on top (CBOM, report, SARIF, metrics, diff, triage, tickets, AI agent access over MCP)" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/keycensus-3d.gif" /></a>

<sub>Click the map to turn it and open any stop ([docs/3d](docs/3d/index.html)).</sub>

## Contents

- [Why it exists](#why-it-exists)
- [At a glance](#at-a-glance)
- [Try the demo](#try-the-demo)
- [Deploy it](#deploy-it)
- [Supported sources](#supported-sources)
- [What it checks](#what-it-checks)
- [What to fix, step by step](#what-to-fix-step-by-step)
- [Outputs and integrations](#outputs-and-integrations)
- [CI/CD](#cicd)
- [Security model](#security-model)
- [Compliance evidence](#compliance-evidence)
- [Who uses this key](#who-uses-this-key)
- [Triage: who fixes what, by when](#triage-who-fixes-what-by-when)
- [Post-quantum migration order](#post-quantum-migration-order)
- [Alerting on change](#alerting-on-change)
- [AI agents (MCP)](#ai-agents-mcp)
- [Maturity and known limits](#maturity-and-known-limits)
- [Documentation](#documentation)
- [Roadmap, contributing and license](#roadmap-contributing-and-license)

## Why it exists

Most organizations cannot say how many keys and certificates they have, where they are, or which
application breaks if one is revoked. Two deadlines make that a problem now:

| Driver | What it requires | Date |
|---|---|---|
| PCI DSS 4.0.1, requirement 12.3.3 | An inventory of cipher suites and protocols in use, reviewed at least once a year | In force since 31 March 2025 |
| NIST transition timelines (30 December 2026) | No new use of quantum-vulnerable public-key cryptography, small curves first | P-256 and Ed25519 after 2027; RSA and P-384 after 2032 |
| US executive order 14412 | Post-quantum key establishment, then signatures, for federal high-value systems | 2030 and 2031 |

You cannot plan a migration for keys you have not counted. keycensus does the counting, and keeps
counting on a schedule so the inventory stays current. The dates and their sources are in
[docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md).

In plain words: keycensus walks the building, finds every key, writes down what lock it opens, how strong
the lock is, how old the key is and who holds it, then hands you a report with the problems first and the
full list in a format auditors and other tools can read.

## At a glance

| Capability | Details |
|---|---|
| Discovers | 32 kinds of source: HSMs, Vault, AWS, Azure and Google Cloud KMS, CipherTrust, KeySafe 5, Voltage, AD CS, Atalla payment HSMs, F5 and NetScaler, Kubernetes, files and keystores, macOS and Windows certificate stores, source code, crypto libraries in programs and images, cryptography packages in lockfiles and SBOMs, CBOMs other tools wrote, Terraform and OpenTofu plans and state, recorded traffic and Zeek logs, Certificate Transparency, GitHub and GitLab developer and deploy keys, how commits and tags are signed, TLS, LDAP and SSH endpoints, DTLS services, HTTP/3 over QUIC, IPsec VPN gateways and WireGuard tunnels, OPC UA servers, whole network ranges |
| Grades | Versioned policy packs mapped to PCI DSS 4.0.1, NIST SP 800-57 and NIST's transition timelines, and an NSA CNSA 2.0 pack; every finding names its control |
| Answers | What do we have, what got worse since the last scan, what breaks if this key is revoked, what must move before each post-quantum date, which application migrates first and why, who fixes each finding and by when |
| Produces | CycloneDX 1.6 / 1.7 CBOM, HTML report, JSON and CSV, SARIF, Prometheus metrics and alerts, a Grafana dashboard, signed evidence, remediation plans and draft tickets, the PCI DSS 4.2.1.1 and 12.3.3 inventories |
| Integrates | CI/CD gates, Dependency-Track, GitHub code scanning, Prometheus, Slack and Teams webhooks, Jira and ServiceNow tickets, ServiceNow CMDB exports, OSCAL POA&M, CODEOWNERS, AI agents over MCP |
| Runs as | A CLI, a scheduled job, a long-running service (`keycensus serve`) with a web UI for owners, due dates and risk exceptions, agents in each network zone reporting to a central server, a container, a Helm chart, or air-gapped |
| Tells you | What to fix, in order: one step per problem, one line per place, with the commands for Docker Compose services, for a person to run |
| Access | Read-only toward every key store, least privilege per source, credentials kept out of the config file (environment, files or your secret store). It writes only its own records and, behind `--apply`, tickets in Jira or ServiceNow. A fix it proposes is a set of commands for a person to run |

<img width="1100" alt="The keycensus HTML report of the demo: an executive summary in plain words (what to fix now, what to plan, what is partly done, what was checked), then the first steps of what to fix" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/report.png" />

## Try the demo

Three minutes, no HSM, cloud account or licence. Needs Docker Desktop, or Docker Engine with compose.

```bash
git clone https://github.com/FlavioImbertDomingos/keycensus.git
cd keycensus
docker compose up -d
```

After about a minute (Vault starts and is seeded, a SoftHSM token is created, an AWS emulator is filled),
open http://localhost:9742/report.html.

| What | Where |
|---|---|
| HTML report | http://localhost:9742/report.html |
| CBOM | http://localhost:9742/cbom.json |
| Inventory | http://localhost:9742/inventory.json |
| Prometheus metrics | http://localhost:9742/metrics |
| Vault UI (token `root`) | http://localhost:8200 |

`docker compose --profile monitoring up -d` adds Prometheus and Grafana (http://localhost:3000,
admin/admin) with a ready dashboard: findings, post-quantum readiness, scan coverage, recent changes,
payment HSMs, certificate expiry, key age and linked applications.

<details>
<summary>What the demo scans</summary>

The code paths are real; only the backends are stand-ins.

| Source | What it is | Findings you will see |
|---|---|---|
| `softhsm` | A real PKCS#11 token (SoftHSM) seeded with 8 keys | 3DES, RSA-1024, an extractable KEK, quantum-vulnerable RSA and EC |
| `vault` | A real HashiCorp Vault dev server with Transit keys and a PKI mount | Exportable key, rotation off, short-lived certificate, AES-128 |
| `fake-aws` | moto, an AWS API emulator that `boto3` cannot tell apart | Rotation disabled, disabled key, quantum-vulnerable signing keys |
| `voltage` | A mock export in Voltage's inventory shape | Rotation overdue (800 days), 3DES, software-only keys |
| `app-certs` | A folder of deliberately flawed PEM files, and a site-to-site WireGuard tunnel | Expired certificate, one expiring soon, RSA-1024, an orphan private key; a quantum-vulnerable tunnel where one peer has no preshared key |
| `edges` | The mock's HTTPS port, and a website whose HTTP/3 lags its TLS (`probe_quic`) | Self-signed, expiring, hybrid post-quantum key exchange on TCP; classical x25519 over QUIC (`quic-key-exchange-differs`) |
| `plant` | A pretend filling-line controller: an OPC UA server (asyncua) | No security offered, the deprecated Basic256 policy, a quantum-vulnerable key exchange |
| applications | Two CycloneDX SBOMs and a declared app, linked to the keys above; `payments-api` is tagged as PCI DSS scope with a `risk:` block | The applications table, `unlinked-asset` findings for orphan keys, the PCI DSS scope section, the migration order |

```
$ docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out

assets:   49  (key=31, certificate=13, protocol=5)
sources:  7/7 complete, 0 partial, 0 failed
findings: critical=1, high=8, medium=18, low=40, info=53

9 problems to fix now. 1 critical and 8 high. Most serious: Certificate has EXPIRED (legacy.batch); RSA-1024
is below the strong-cryptography minimum (old.reporting, and 1 more like it); Private key file is readable by
every account on the host (orphan-rsa.key).
Partly done: 2 of 5 connections checked protect their traffic against future quantum computers. Traffic
recorded today on the other 3 could be read later.

  [critical] legacy.batch — Certificate has EXPIRED
  [high    ] old.reporting — RSA-1024 is below the strong-cryptography minimum
  [high    ] orphan-rsa.key — Private key file is readable by every account on the host
  [high    ] plant:4840 — OPC UA server accepts sessions with no security and no sign-in
  [high    ] plant:4840 — OPC UA server offers deprecated Basic256
  [medium  ] WireGuard wg0 — WireGuard key exchange x25519 is quantum-vulnerable
  ...
```

Every finding says what is wrong, why it matters, what to do and which control it maps to
(`PCI-DSS-4.0:3.7.4`, `NIST-IR-8547`, and so on).

</details>

## Deploy it

### Install

```bash
brew install flavioimbertdomingos/keycensus/keycensus    # macOS and Linux
pipx install "keycensus[all]"                            # or only the extras you need: [vault], [aws], [azure] ...
```

Single-file binaries for Linux and macOS, with build provenance, are on the releases page. A container
image and a Helm chart are in the repository. Python 3.11 or later. Details: [docs/INSTALL.md](docs/INSTALL.md).

### Configure

```bash
keycensus init
```

`init` asks which sources you run and the few settings each needs. It never asks for a secret, only for
where the secret is kept. It then tests every source with `keycensus doctor` and runs the first scan.

A configuration describes sources and where their credentials come from:

```yaml
policy: default
secrets:                          # keycensus's own credentials (docs/SECRETS.md)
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
    pin_vault: secret/data/keycensus/luna-payments#pin
  - name: aws-org                 # every account in the AWS Organization, every enabled region
    type: aws-kms
    organization: true
    regions: all
  - name: corp-pki
    type: adcs
    ldap_url: ldaps://dc01.corp.example.com
    username: svc-keycensus@corp.example.com
    password_env: ADCS_LDAP_PASSWORD
  - name: dc-east                 # find TLS, LDAP and SSH endpoints nobody listed
    type: network
    cidrs: [10.20.0.0/22]
```

<details>
<summary>A fuller example with every kind of source</summary>

```yaml
sources:
  - name: vault-prod
    type: vault
    url: https://vault.example.com:8200
    token_env: VAULT_TOKEN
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
  - name: atalla-auth-prod        # MFK per unit, fleet consistency, AKB inventory
    type: atalla
    hsms: ["10.20.0.11:7000", "10.20.0.12:7000"]
    expect_mfk_check: 08D7B4
  - name: lb-dc1                  # certificates, keys and the virtual servers that serve them
    type: f5-bigip
    url: https://bigip-dc1.example.com
    username: keycensus
    password_env: F5_PASSWORD
  - name: adc-dc1
    type: netscaler
    url: https://adc-dc1.example.com
    username: keycensus
    password_env: NETSCALER_PASSWORD
  - name: app-certs               # PEM/DER, PKCS#12, JKS/JCEKS, SSH keys and certificates
    type: files
    paths: [/etc/ssl/app, /opt/kafka/config, /etc/ssh]
    keystore_passwords: [{password_env: KAFKA_KEYSTORE_PASSWORD}]
  - name: edges
    type: tls
    endpoints: ["api.example.com:443", "ldap://dc01.corp.example.com"]   # ldap:// is StartTLS on 389
  - name: prod-cluster            # TLS and Opaque secrets, cert-manager, who mounts each
    type: kubernetes
    context: prod
  - name: public-certs            # every public certificate the CT logs hold for your domains
    type: ct
    domains: [example.com]
    expected_issuers: ["Let's Encrypt", "DigiCert"]
  - name: payments-repo           # hard-coded keys and crypto API calls
    type: code
    paths: [/src/payments-api]

applications:                     # join SBOMs to the keys each application uses
  - sbom: sboms/payments-api.cdx.json
    owner: payments-team
    uses:
      - {source: luna-payments, name: "pan-*"}
      - {principal: "arn:aws:iam::*:role/payments-api*"}
```

Every option is in [docs/COLLECTORS.md](docs/COLLECTORS.md); a commented template is in
[config/keycensus.example.yml](config/keycensus.example.yml).

</details>

### Run

| Mode | Command | Use it for |
|---|---|---|
| One scan | `keycensus scan -c keycensus.yml -o out` | Audits, first inventory, ad hoc checks |
| Scheduled | the same command from cron, a CI schedule or the Helm CronJob | A dated inventory for every review |
| Service | `keycensus serve -c keycensus.yml --interval 6h` | Continuous inventory, `/metrics` for Prometheus, the report behind sign-in |
| A team deciding together | add a `ui:` block and OIDC sign-in, open `/ui/` | Owners, due dates, risk exceptions with two approvers, the annual PCI DSS 12.3.3 review ([docs/WEB-UI.md](docs/WEB-UI.md)) |
| Several network zones | `keycensus agent -c agent.yml` in each zone, `keycensus server run -c server.yml` centrally | One inventory across zones; agents only connect out and sign every result ([docs/AGENT-SERVER.md](docs/AGENT-SERVER.md)) |
| Kubernetes | `helm install keycensus ./helm/keycensus -f my-values.yaml` | A Deployment, a CronJob, or both ([docs/HELM.md](docs/HELM.md)) |
| A whole estate, from your computer | `ansible-playbook deploy/ansible/scan.yml` | Linux and Windows servers with nothing left installed, plus load balancers, VPN gateways and cloud key stores read over their APIs, in one report ([deploy/ansible](deploy/ansible/README.md)) |
| Air-gapped | `keycensus scan --offline -c keycensus.yml -o out --redact-paths` | Isolated networks; carry the signed result out ([docs/OFFLINE.md](docs/OFFLINE.md)) |

When a source fails or comes back partial, `keycensus doctor` names the missing permission and the file in
[`deploy/`](deploy/README.md) that grants it ([docs/DOCTOR.md](docs/DOCTOR.md)).

## Supported sources

| Category | Sources | Test stage |
|---|---|---|
| HSMs | PKCS#11 (Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco, YubiHSM, SoftHSM) | Integration-tested (SoftHSM) |
| Payment HSMs | Utimaco Atalla: MFK per unit, fleet consistency, self test, AKB key inventory | Implemented (mock HSM in CI) |
| Key managers | HashiCorp Vault (Transit, PKI), Thales CipherTrust Manager, Entrust KeySafe 5, OpenText Voltage (export) | Vault integration-tested; others implemented |
| Cloud KMS | AWS KMS and CloudHSM key stores, Azure Key Vault and Managed HSM, Google Cloud KMS; one account or the whole organization | AWS integration-tested (emulator); Azure and GCP implemented |
| Source control | GitHub and GitLab: members' SSH, signing and GPG keys, deploy keys, and GitLab's SSH key restrictions | Implemented |
| Commit signing | Local clones: how commits and tags are signed (OpenPGP, SSH, X.509 and the ML-DSA hybrid SSH key), month by month, and with which keys | Implemented (real repositories and GnuPG in CI) |
| Recorded traffic | Packet captures (pcap, pcapng) and Zeek logs: the TLS, SSH, IKEv2, HTTP/3, OpenVPN and WireGuard handshakes clients and servers actually negotiated, servers that carry logins or data with no encryption, the certificates TLS 1.2 sends, and how many clients already offer post-quantum key exchange. Nothing is sent | Integration-tested (tcpdump, OpenSSH, Zeek 9.0) |
| Crypto packages | Lockfiles and SBOMs (npm, PyPI, Maven, Go, NuGet, Cargo): JWT libraries, Bouncy Castle, node-forge and other cryptography packages, whether each can do post-quantum, and which are no longer maintained | Implemented |
| CBOMs from other tools | CycloneDX 1.6 and 1.7 CBOMs from scanners, build plugins and vendors: their certificates, keys, protocols and algorithms, graded by the same policy | Integration-tested (CBOMkit-theia) |
| Infrastructure code | Terraform and OpenTofu plans and state: KMS and Key Vault keys, certificates and the TLS policies of AWS, Azure and Google load balancers, CDNs and API gateways before they are deployed, and the private keys Terraform keeps in state. Reads files only ([docs](docs/COLLECTORS.md#terraform-terraform-and-opentofu-plans-and-state)) | Tested on OpenTofu 1.11 plans and state |
| PKI | Microsoft AD CS (CA certificates, templates, issued certificates), Certificate Transparency logs | CT integration-tested; AD CS implemented |
| Load balancers | F5 BIG-IP (iControl REST), NetScaler (NITRO), with the virtual servers that serve each certificate | Implemented |
| Platforms | Kubernetes secrets and cert-manager, with the pods and ingresses that use them | Integration-tested (kind) |
| Files and code | PEM/DER, PKCS#12, JKS/JCEKS, SSH keys, OpenPGP keys and keyrings, WireGuard and OpenVPN tunnels and their keys; hard-coded keys and crypto calls in Python, Java, Go, JS/TS, C#, C, following constants, wrapper functions and local variables and skipping strings and comments; measured on 24 open-source repositories ([accuracy](docs/CODE-ANALYSIS.md#on-real-repositories)) | Integration-tested |
| Hosts and images | macOS Keychain, Windows certificate stores (with each key's provider and export policy); OpenSSL, BoringSSL, GnuTLS, NSS, Go and other TLS library versions in programs and container images | Implemented (library versions checked against this host's real libraries) |
| Network | TLS (including hybrid and ML-KEM key exchange), LDAP StartTLS and LDAPS, SSH (including hybrid post-quantum host keys); discovery across CIDR ranges | Integration-tested |
| VPN gateways | IPsec / IKEv2: encryption, integrity and DH group a gateway accepts, and ML-KEM as an additional key exchange (RFC 9370), read before any login | Implemented (checked against strongSwan 6.0.4) |
| DTLS | TLS over UDP (VoIP and WebRTC, VPN fast paths, CoAP): the version, cipher suite and key exchange a client gets, ML-KEM in DTLS 1.3 included, the DTLS 1.2 certificate and whether DTLS 1.0 is still accepted | Integration-tested (OpenSSL 4.1 and 3.0) |
| HTTP/3 | The TLS 1.3 group and cipher suite HTTP/3 clients get over QUIC, compared with TLS on TCP for the same host, read from the server's first packets | Integration-tested (aioquic) |
| Industrial (OT) | OPC UA servers: the security policies and modes, sign-in types and server certificate each one accepts, read with GetEndpoints and no session | Integration-tested (asyncua server) |

"Integration-tested" means run in CI against a real implementation or an emulator; "implemented" means
tested against recorded or documented API responses. Each collector's test bed and limits are in
[docs/QUALIFICATION.md](docs/QUALIFICATION.md). A new source is one Python class
([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).

## What it checks

<img width="1100" alt="Findings in the report of the demo, ranked by severity: expired certificates, RSA-1024, a private key file every account can read, an OPC UA server with no security, 3DES in an HSM, each with the asset, where it is, the source and the PCI DSS or NIST control" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/findings.png" />

| Area | Examples of findings | Controls |
|---|---|---|
| Algorithms and key sizes | DES, 3DES, RC4; RSA below 2048, ECC below 224, AES below 128; SHA-1 or MD5 signatures | PCI 3.5.1, 3.7.1, 4.2.1; NIST 800-131A |
| Key lifecycle | Older than its cryptoperiod, rotation off, no creation date | PCI 3.7.4; NIST 800-57 |
| Key protection | Exportable, in software instead of an HSM, world-readable key files, the same private key in several places | PCI 3.6.1, 3.6.1.2 to 3.6.1.4, 3.7.3 |
| Certificates | Expired or expiring, self-signed, unexpected issuer in CT logs, chains with a P-256 CA key that Windows (2027-02-23), Chrome, Edge, Firefox and Apple (2027-03-15) stop trusting | PCI 4.2.1, 4.2.1.1 |
| Protocols | TLS below 1.2 or without 1.3, weak cipher suites, no forward secrecy, weak SSH algorithms, VPN gateways that accept DH groups 1, 2 or 5, 3DES or SHA-1, OPC UA servers with no security, deprecated policies or passwords in the clear, LDAP without StartTLS; old versions the scanning host could not test are reported as not tested, never as refused | PCI 4.2.1, 12.3.3 |
| Post-quantum | Quantum-vulnerable encryption keys (harvest now, decrypt later), signing keys, classical key exchange in TLS, SSH, IKEv2 and OPC UA, SSH servers without a post-quantum host key; hybrids (ML-KEM key exchange, ML-DSA SSH keys) noted as temporary | NIST IR 8547; EO 14412; PCI 12.3.3 |
| PKI and platforms | AD CS templates that allow weak keys, cert-manager reusing private keys | PCI 3.7.1, 3.7.4 |
| Code | Committed private keys and keystores, MD5 and SHA-1 calls, ECB mode, weak keystore types and passwords; optionally, `keycensus:ignore` without a reason | PCI 3.5.1, 3.6.1, 12.3.3 |
| Crypto libraries | OpenSSL past its end of support; library versions that cannot offer post-quantum key exchange, or only if enabled | PCI 12.3.4, 6.3.3, 12.3.3; NIST IR 8547 |
| Payment HSMs | Units on different MFKs, an MFK that is not the ceremony record's, stored keys that do not reconcile | PCI 3.6.1, 3.7.5 |

Each finding also says whose fix it is: yours, a public CA's, the OS vendor's or a product vendor's.
Trust-store roots, bundled CA files and provider-managed keys are listed apart, so they do not bury what
you can act on ([who can fix it](docs/POLICY.md#who-can-fix-it)).

Thresholds and severities live in a versioned policy pack, and every finding records the pack and version
that produced it. Copy the default, change the numbers, pass `--policy`. Every rule:
[docs/POLICY.md](docs/POLICY.md).

## What to fix, step by step

A scan of a few servers can give fifty findings that come down to five jobs. The report starts with those jobs.
Findings that repeat are one step, with a line for each place: an old OpenSSL in five Docker images is one
step with five lines, and each line says what to change for that image.

<img width="1100" alt="One step of the report: five Docker images with an OpenSSL past its end of support, each with the version it carries, the server it is on, the container that uses it and what to do, with the commands for Compose services and a backup first for the database" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/what-to-fix.png" />

`keycensus scan` and `keycensus merge` print the same steps, and an AI assistant gets them from `what_to_fix`
([AI agents](#ai-agents-mcp)). Every finding of every source has text on how to fix it. Ready commands exist so
far for Docker Compose services, AWS KMS key rotation and cert-manager renewal. keycensus prints them and never
runs them.

[docs/EXAMPLES.md](docs/EXAMPLES.md) has six questions you can try right away with made-up servers: is my
website ready for post-quantum, what do I fix first, what NIST's 2027 date affects, and more.

## Outputs and integrations

| Output | For | Notes |
|---|---|---|
| `cbom.json` | Auditors, Dependency-Track, migration tools | CycloneDX 1.6, or 1.7 with Cryptography Registry names; schema-validated in CI ([docs/CBOM.md](docs/CBOM.md)) |
| `report.html` | People | Self-contained; opens with an executive summary (fix now, plan, done, not checked) and then [what to fix, step by step](#what-to-fix-step-by-step) |
| `inventory.json`, `inventory.csv` | Scripts, spreadsheets, GRC uploads | Everything, including raw source fields |
| `keycensus.sarif` | GitHub code scanning | Findings at file and line on the pull request ([docs/SARIF.md](docs/SARIF.md)) |
| `/metrics` | Prometheus and Grafana | Findings, coverage, expiry, key age, post-quantum dates, change counters; alert rules and dashboard included ([docs/ALERTING.md](docs/ALERTING.md)) |
| `diff.json`, `changes.json` | Change review, alerting | What changed since the last scan and how urgent it is ([docs/DIFF.md](docs/DIFF.md)) |
| `gl-sast-report.json` | GitLab merge requests | Code findings in GitLab's security widget and vulnerability report, with `-f gitlab-sast` ([docs/CI.md](docs/CI.md#gitlab-ci)) |
| `review.md` | Pull and merge requests | Crypto calls the change adds and removes, and whether it adds quantum exposure; fails the pipeline with `--fail-on-new-rule` or `--fail-on-quantum-increase` ([docs/CI.md](docs/CI.md)) |
| `manifest.json` and signatures | Assessors | SHA-256 of every output, Ed25519 and ML-DSA-65 signatures, optional RFC 3161 timestamp; `keycensus verify` checks them |
| `audit.jsonl` | Security, assessors | Every scan, config change, report read and refused request, hash-chained |
| Dependency-Track | Software composition teams | `keycensus upload dtrack` ([docs/DEPENDENCY-TRACK.md](docs/DEPENDENCY-TRACK.md)) |
| Webhooks | Slack, Teams | Page-worthy changes, for teams without Prometheus |
| `keycensus merge` | Teams that scan server by server | One report from several scans' `inventory.json` files, with every asset and finding they have ([docs/DIFF.md](docs/DIFF.md#several-scans-in-one-report)) |
| `keycensus triage` | Security and application teams | A remediation plan and draft ticket per asset: owner, blast radius, due date, steps ([docs/TRIAGE.md](docs/TRIAGE.md)) |
| `keycensus board` | Board, steering group | One page: what you don't know yet, what NIST's dates affect, which vendors have not answered and by when to replace them, and what to decide ([docs/BOARD.md](docs/BOARD.md)) |
| `keycensus pqc-plan` | Security leadership, architects | Applications in post-quantum migration order, by Mosca's X + Y > Z, with the reasons ([docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md#migration-order)) |
| `keycensus tickets` | Jira, ServiceNow, GRC tools | One ticket per finding, closed only when a complete scan shows the fix; CSV and OSCAL POA&M exports ([docs/TICKETS.md](docs/TICKETS.md)) |
| `keycensus mcp` | AI agents | Eleven read-only tools over the inventory, the to-do list, the board summary and triage included, and on request one that writes down a fix for a person to make ([docs/MCP.md](docs/MCP.md)) |

## CI/CD

Run a scan in the pipeline and fail the build on what matters to you:

```bash
keycensus scan -c keycensus.yml -o out -f json -f sarif --fail-on high                        # any high or critical finding
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-new high      # only new ones
keycensus scan -c keycensus.yml -o out --baseline last/inventory.json --fail-on-page          # the estate got worse
keycensus scan -c keycensus.yml -o out --baseline main/inventory.json \
  --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase                              # a merge request adds quantum exposure
keycensus scan -c keycensus.yml -o out --require-complete                                     # every source scanned in full
```

| Exit code | Meaning |
|---|---|
| 0 | Passed |
| 1 | Findings at or above `--fail-on` |
| 2 | A source failed |
| 3 | New findings at or above `--fail-on-new`, of a `--fail-on-new-rule` rule, or more quantum-vulnerable calls in code (`--fail-on-quantum-increase`) |
| 4 | The inventory changed (`keycensus diff --fail-on-change`) |
| 5 | A page-worthy change (`--fail-on-page`) |
| 6 | The scan was not complete (`--require-complete`) |

Add `keycensus triage -i out/inventory.json -o out/plans.md` to the job to keep a draft ticket per
problem with each run, or `keycensus tickets sync --apply` to keep one Jira or ServiceNow ticket per
finding, closed when a complete scan shows the fix ([docs/TICKETS.md](docs/TICKETS.md)). Upload `keycensus.sarif` to GitHub code scanning to see code findings on the pull request, and
`cbom.json` to Dependency-Track to keep a CBOM next to each SBOM. With a baseline, `review.md` is the comment
to post on the pull or merge request; [docs/CI.md](docs/CI.md) has the GitHub Actions and GitLab CI jobs.

## Security model

keycensus is built to be safe to point at production key stores.

| Concern | How keycensus handles it |
|---|---|
| Access | Every collector uses list, describe and read calls only. The PKCS#11 collector reads public attributes, never key values. |
| Least privilege | A policy or role per source in [`deploy/`](deploy/README.md), explained in [docs/PERMISSIONS.md](docs/PERMISSIONS.md); `doctor` shows what is missing. |
| Credentials | From Vault (AppRole, Kubernetes, Agent), AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, files or environment variables; never the config file ([docs/SECRETS.md](docs/SECRETS.md)). |
| The service | `serve` requires a token or OIDC sign-in and can serve HTTPS; with `audit:` on, it logs who read what. |
| Agents | The server takes only results signed by a registered agent's Ed25519 and ML-DSA-65 keys, for its own name, with a rising sequence number, and only for that agent's sources. It cannot connect into a zone or tell an agent what to scan ([docs/AGENT-SERVER.md](docs/AGENT-SERVER.md)). |
| Evidence integrity | Signed manifests (Ed25519 and post-quantum ML-DSA-65), RFC 3161 timestamps, a hash-chained audit log. |
| Isolated networks | `--offline` makes no outbound connection (proven with strace in CI); `--redact-paths` hides file paths. |
| Writes | `keycensus tickets sync --apply` creates and closes tickets in Jira or ServiceNow, never edits one. keycensus never changes a scanned system: it holds read-only credentials only, and a fix it proposes (turn on KMS key rotation, renew a cert-manager certificate) is a set of commands for a person to run with their own credentials ([docs/PROPOSALS.md](docs/PROPOSALS.md)). |
| The web UI | Roles come from OIDC groups in the config; nobody approves their own risk exception, and critical and high ones need two approvers. API tokens only read; every change needs a signed-in person, passes a CSRF and origin check, and is written to the audit log. It changes keycensus's own records only ([docs/WEB-UI.md](docs/WEB-UI.md)). |
| Supply chain | Release binaries carry GitHub build provenance; CI pins actions by commit. |

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Compliance evidence

keycensus produces evidence for your assessment, not a verdict.

| Standard | What keycensus gives you |
|---|---|
| PCI DSS 4.0.1 12.3.3 | The CBOM is the inventory of cipher suites, protocols, keys and certificates; a scheduled scan dates each review. Tag what carries PAN with `pci_scope` and the report lists the in-scope protocols and cipher suites apart, counting what nobody tagged ([docs/PCI-SCOPE.md](docs/PCI-SCOPE.md)) |
| PCI DSS 4.0.1 3.6 and 3.7 | Findings for key storage, custodians, locations, strength and cryptoperiods, with the policy that set the thresholds |
| PCI DSS 4.0.1 4.2.1 and 4.2.1.1 | Certificates and keys protecting data in transit, with issuers, expiry and trust; the in-scope ones in their own table |
| NIST SP 800-57 and 800-131A | Security strength per asset, cryptoperiods, disallowed algorithms and sizes |
| Remediation evidence | One Jira or ServiceNow ticket per finding, closed only after a complete scan shows the fix, and an OSCAL 1.1.2 POA&M or CSV for the GRC tool (`keycensus tickets`, [docs/TICKETS.md](docs/TICKETS.md)) |
| NIST IR 8547, EO 14412 | Every quantum-vulnerable asset, sorted by the date it must move, with the applications that use it, and the applications ranked by Mosca's X + Y > Z (`keycensus pqc-plan`, [docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md#migration-order)) |

For an assessor: a dated `cbom.json` and `report.html` from a scheduled scan, the policy pack, the signed
manifest and the ticket trail for the findings. The mapping, control by control, is in
[docs/COMPLIANCE.md](docs/COMPLIANCE.md). Control text there is paraphrased; read the standard.

## Who uses this key

<img width="1233" alt="Who uses this key: inferred evidence from key stores, AD CS and Kubernetes, declared evidence from SBOMs, observed use from audit logs, the join, and what comes out" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/who-uses-this-key.png" />

An incident starts with one question: if this key is revoked now, what stops working? keycensus answers
it from three kinds of evidence.

| Evidence | Where it comes from | What it tells you |
|---|---|---|
| Inferred | Key store grants and policies (AWS, GCP, Azure, Vault, CipherTrust), AD CS enrollment, Kubernetes mounts, F5 and NetScaler virtual servers, Atalla key owners | Who may use the key |
| Declared | Your SBOMs (CycloneDX, SPDX 2.2 and 2.3), the `applications:` block, and a ServiceNow CMDB export matched by hostname, cloud account or tag | Which application owns the key, and who owns the application |
| Observed | CloudTrail, the Vault audit device, Key Vault `AuditEvent`, Google Cloud Audit Logs | Who actually called the key, and when |

```
$ keycensus link -c keycensus.yml -i out/inventory.json -o out
  payments-api        14 assets     2 findings  worst high
  auth-service         6 assets     0 findings  worst -
  batch-reporting      3 assets     1 findings  worst medium
4 asset(s) not linked to any application
```

A key nothing claims gets an `unlinked-asset` finding: either it is dead weight or nobody has mapped what
depends on it. The CBOM gets application components with `dependsOn` edges, so Dependency-Track 5.1 and
later can draw the graph. Authorization is not use, and scope differs by platform (Azure authorizes per
vault, not per key); [docs/LINKING.md](docs/LINKING.md) and [docs/OBSERVED-USE.md](docs/OBSERVED-USE.md)
explain how to read each. Ambiguous CMDB matches are listed, never picked, and the report's link helper
writes the `applications:` entry for any key nobody claims.

<img width="1100" alt="Observed use in the report: CloudTrail and Vault audit logs with their windows, each key's callers with operations, refused calls, last call and whether the key store authorises them, and the authorised consumers that never called" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/observed-use.png" />

## Triage: who fixes what, by when

A list of findings is not a plan. `keycensus triage` turns each asset that needs work into one: priority,
due date and why, owner, everything that uses it, the same problem on other assets, the steps, what a scan
must show for it to count as done, and a ticket to paste into Jira or ServiceNow.

```
$ keycensus triage -i out/inventory.json --top 1

## [P1] reports.demobank.example: Certificate has EXPIRED

**Due:** 2026-12-17 (critical finding: fix now).
**Owner:** unknown. Nothing links this asset to an application or a team yet.

### Same problem elsewhere
- `quantum-vulnerable` on 12 other asset(s), e.g. jwt, vpn.demobank.example ...

### Steps
1. Find the owner: link the asset to its application (`applications:` in the config, or a CMDB export) ...
2. Renew immediately; anything validating it is failing or about to.
3. Add to the PQC migration plan required by PCI DSS 12.3.3; target ML-DSA / SLH-DSA for signatures.

### Done when
A complete scan no longer reports cert-expired, quantum-vulnerable on kc-7821bb6daee0.
```

Owners come from linked applications, a ServiceNow CMDB export (matched by hostname, cloud account or tag;
ambiguous matches are listed, never picked) and CODEOWNERS. For keys nobody claims, the report's link
helper writes the `applications:` entry to paste. Plans are built from the inventory alone, with no model
and no network, so the same scan always gives the same plan; an AI agent gets the same plans through the
MCP `triage` tool. To track the work, `keycensus tickets sync` files one Jira issue or ServiceNow record per
finding and closes it only when a complete scan shows the fix; `keycensus tickets export` writes CSV or an
OSCAL POA&M for GRC tools. Details: [docs/TRIAGE.md](docs/TRIAGE.md), [docs/TICKETS.md](docs/TICKETS.md),
[docs/LINKING.md](docs/LINKING.md).

## Post-quantum migration order

The report's post-quantum section says how many keys fall due at each NIST date. Migrations are planned per
application, so `keycensus pqc-plan` ranks applications by Mosca's inequality: data protected by RSA or
elliptic-curve key establishment today can be recorded now and read later, so it is at risk when the years
it must stay confidential (X) plus the years the move takes (Y) exceed the years until a quantum computer
(Z, the end of 2032 by default, a planning assumption).

```
$ keycensus pqc-plan -i out/inventory.json

 1. payments-api  [start now]  owner: payments-team
    X 10 + Y 2 vs Z 6: AT RISK; 2 key-establishment, 0 signature, 1 already post-quantum
    - harvest now, decrypt later: its data must stay confidential 10 years and the move takes 2, ...
    - pci data
    - internet exposure
    - effort medium: 2 key(s), certificate(s) and endpoint(s) in 1 place(s); hardware or payment key stores (pkcs11)
```

Data classification, years confidential, exposure, post-quantum support and migration years come from each
application's `risk:` block or the CMDB; whatever was assumed instead is named, so the order can be corrected
rather than trusted blindly. Applications whose move would finish after NIST disallows the algorithms they
use (the end of 2027 for P-256 and similar curves), or after the 2030 date in EO 14412, are flagged. The order is also in the report and the MCP `pqc_plan` tool. Details:
[docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md#migration-order).

## Alerting on change

A finding says the estate is in a bad state. The alert people need is that it got worse an hour ago.
Every scan is compared with the previous one, and each change gets a kind and an urgency:

```
$ keycensus changes before/inventory.json out/inventory.json

PAGE (4):
  [asset-removed] luna/legacy-tde is gone and was active at the last scan
  [key-became-exportable] luna/payments-kek can now be exported
  [rotation-disabled] luna/payments-kek rotation DISABLED
  [source-broken] source vault is failing: connection refused

DIGEST (2):
  [asset-added] aws/new-cmk appeared (AES-256)
  [consumer-added] aws/payments-cmk: new consumer(s) role/analytics
```

`serve` exports `keycensus_change_total{kind,urgency,source}`, six alert rules ship in
`prometheus/alerts/`, and a webhook sends page-worthy changes to Slack or Teams. Urgency can be remapped per
estate. A scan that could not see a source never reports its keys as removed. Details:
[docs/ALERTING.md](docs/ALERTING.md).

## AI agents (MCP)

<img width="1233" alt="An AI agent reads the inventory: the agent asks which keys must move before the 2030 post-quantum key-establishment date, calls the pqc_plan tool of keycensus mcp, and answers from the inventory.json result; eleven read-only tools, the to-do list and triage included; guardrails for untrusted text, path redaction, no key material and a hash-chained audit log; fix proposals, where an agent proposes and a person makes the change, and the central server next" src="https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/main/docs/img/ai-agent-mcp.png" />

`keycensus mcp` gives an AI agent read-only access to what a scan found, over the Model Context Protocol.
Any MCP client (a desktop assistant, a coding agent, your own agent framework) starts it as a local server:

```json
{
  "mcpServers": {
    "keycensus": {
      "command": "keycensus",
      "args": ["mcp", "--inventory", "/path/to/out/inventory.json", "--redact-paths", "--audit-log", "/path/to/mcp-audit.jsonl"]
    }
  }
}
```

Ask "What should I fix first, and how?" and the agent calls `what_to_fix`, which returns the report's steps with
their commands for you to read and run. The `triage` tool drafts a remediation plan for an asset: who owns it,
what uses it, when it is due and what to do, built from the inventory alone so it can be checked
([docs/TRIAGE.md](docs/TRIAGE.md)). No tool scans, connects to a source, files a ticket or changes anything. Started with
`--allow-proposals`, one more tool writes down keycensus's fix for a finding as the commands a person would run;
keycensus never runs them ([docs/PROPOSALS.md](docs/PROPOSALS.md)). Text copied from scanned systems, such as
certificate subjects and key labels, is marked as untrusted, stripped of control characters and cut to 300
characters, because a certificate subject is a place an attacker can write instructions. The inventory
holds no key material, and every tool call can be written to the audit log. Details:
[docs/MCP.md](docs/MCP.md).

## Maturity and known limits

- Integration-tested in CI against real implementations or emulators: PKCS#11 (SoftHSM), Vault, AWS KMS and
  Organizations (moto), files and keystores, TLS and StartTLS, SSH, network discovery, Certificate
  Transparency, Kubernetes (kind with cert-manager) and code scanning.
- Tested against recorded or documented API responses, not yet against a live system: Azure Key Vault,
  Google Cloud KMS, CipherTrust Manager, KeySafe 5, AD CS, F5 BIG-IP, NetScaler, Atalla, the macOS Keychain,
  the Windows certificate store and cloud organization discovery. A redacted real response from any of these is the most useful issue you can open.
- Jira and ServiceNow tickets are tested against recorded API shapes, not yet a live instance; run
  `keycensus tickets sync` without `--apply` first to see what it would do.
- Voltage SecureData has no public inventory API, so the `voltage` collector reads an export.
- A source that failed or was only partly scanned is reported as such, and what it missed is carried
  forward as not observed, never as removed or resolved.
- Code analysis finds half the crypto calls in 12 held-out open-source repositories, and nine in ten of those
  in the APIs it covers, at 91% precision. JOSE libraries, key derivation and HMAC classes are mostly outside
  what it reads ([docs/CODE-ANALYSIS.md](docs/CODE-ANALYSIS.md#on-real-repositories)).
- keycensus never states a FIPS 140 level it cannot back with a CMVP certificate number.
- Cryptoperiod defaults (365 days symmetric, 730 days asymmetric) are a starting point; set your own.

## Documentation

| For | Read |
|---|---|
| Getting started | [EXAMPLES](docs/EXAMPLES.md) · [Try it in 30 minutes (PDF)](docs/Try-KeyCensus.pdf) · [Training guide (PDF)](docs/KeyCensus-training-guide.pdf) · [INSTALL](docs/INSTALL.md) · [COLLECTORS](docs/COLLECTORS.md) · [CODE-ANALYSIS](docs/CODE-ANALYSIS.md) · [OT and OPC UA](docs/OT.md) · [DOCTOR](docs/DOCTOR.md) · [FAQ](docs/FAQ.md) |
| Operations | [PERMISSIONS](docs/PERMISSIONS.md) and [deploy/](deploy/README.md) · [WEB-UI](docs/WEB-UI.md) · [AGENT-SERVER](docs/AGENT-SERVER.md) · [SECRETS](docs/SECRETS.md) · [HELM](docs/HELM.md) · [OFFLINE](docs/OFFLINE.md) · [ALERTING](docs/ALERTING.md) · [DIFF](docs/DIFF.md) · [CI](docs/CI.md) |
| Security and compliance | [COMPLIANCE](docs/COMPLIANCE.md) · [PCI-SCOPE](docs/PCI-SCOPE.md) · [POLICY](docs/POLICY.md) · [PQC-TIMELINE](docs/PQC-TIMELINE.md) · [CHROME-P256](docs/CHROME-P256.md) · [QUALIFICATION](docs/QUALIFICATION.md) · [SECURITY](SECURITY.md) |
| Ownership and use | [TRIAGE](docs/TRIAGE.md) · [PROPOSALS](docs/PROPOSALS.md) · [LINKING](docs/LINKING.md) · [OBSERVED-USE](docs/OBSERVED-USE.md) · [IDENTITY](docs/IDENTITY.md) |
| Integrations | [TICKETS](docs/TICKETS.md) · [CBOM](docs/CBOM.md) · [DEPENDENCY-TRACK](docs/DEPENDENCY-TRACK.md) · [SARIF](docs/SARIF.md) · [MCP](docs/MCP.md) · [INTEGRATION-TESTS](docs/INTEGRATION-TESTS.md) |
| Developers | [ARCHITECTURE](docs/ARCHITECTURE.md) · [CONTRIBUTING](CONTRIBUTING.md) · [CHANGELOG](CHANGELOG.md) · [3D map](docs/3d/index.html) |
| Training videos | [training/](training/README.md): the episodes, how they are recorded, and the check that keeps them current |

## Roadmap, contributing and license

[docs/ROADMAP.md](docs/ROADMAP.md) lists what comes next, in order, with the stage each item has reached
and the test it must pass. Planned next: runs against real vendor HSMs, appliances, managed Kubernetes and
cloud tenants; a second reader for the code-analysis labels; and runs on a real estate by someone other than the
author, the stage the roadmap calls field-validated. What already shipped is in [CHANGELOG.md](CHANGELOG.md).

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Thanks to
[Jitendra Bhargude](https://www.linkedin.com/in/jitendrabhargude/) for suggesting alerting on change.

Sister project: [luna-exporter](https://github.com/FlavioImbertDomingos/luna-exporter), Prometheus
monitoring for Thales Luna appliances.

Apache-2.0. Not affiliated with Thales, Entrust, Utimaco, OpenText, HashiCorp, F5, Cloud Software Group,
AWS, Microsoft or Google.
