<section class="cover">
<p class="kicker">Training guide</p>
<h1 class="title">KeyCensus, step by step</h1>
<p class="lede">From the first install to scans in CI and an AI agent that reads your inventory. Every step has the command to type, what you should see, and why it works that way.</p>
<div class="meta">
<div><p class="label">Covers</p><p>keycensus 0.49.0: a page for the board with the vendors who have not answered, a report that says what to fix, step by step, and the same to-do list for an AI assistant, NIST's dates of December 2026, several scans merged into one report, Terraform and OpenTofu plans read before they are deployed, one Ansible playbook for Linux and Windows servers, load balancers and cloud, code analysis measured on 24 open-source repositories and local variables followed, a web UI with roles for owners, due dates and risk exceptions, agents in each network zone and a central server, with retention, backup and a measured scale limit, HSM readiness for post-quantum, read-only toward every scanned system, with fix proposals for a person to make, DNP3 Secure Authentication in captures, CBOMs from other tools, VPN tunnels and plaintext protocols in captures, DTLS services, OpenVPN configurations and keys, recorded traffic and Zeek logs, CPE names for each endpoint, the cryptography packages applications pull in, OpenPGP key files, SARIF in NCCoE's common format, how commits and tags are signed, HTTP/3 over QUIC and WireGuard tunnels, developer and deploy keys on GitHub and GitLab, GitLab security reports, OPC UA servers on plant networks, the CNSA 2.0 pack, crypto-agility and a quantum gate for merge requests</p></div>
<div><p class="label">Time</p><p>about four and a half hours for the labs, in one sitting or in modules</p></div>
<div><p class="label">You need</p><p>a Mac or Linux machine, Docker, Python 3.11 or later, and a terminal</p></div>
<div><p class="label">Project</p><p>github.com/FlavioImbertDomingos/keycensus</p></div>
</div>
</section>

## Contents {.contents}

<!-- toc -->

## How to use this guide

The guide has 19 modules. Modules 1 to 5 get you from nothing to a first scan of your own. Modules 6 to 17 each teach one part of KeyCensus and can be read in any order once the first five are done. Module 18 is a troubleshooting reference and module 19 a one-page list of commands.

Every lab runs against the demo stack that ships with KeyCensus: a real HashiCorp Vault, an AWS KMS emulator, a mock Voltage export, two TLS endpoints (one with HTTP/3), a pretend plant controller speaking OPC UA, a folder of flawed certificate files with a WireGuard tunnel, and a small code repository. Nothing in the labs touches a real system, so you can break things and start again.

##### How each module is laid out

- *What you will learn* says what the module is for.
- Steps are numbered. Type the commands in order.
- Grey blocks are commands. Blocks with a dark green edge are what KeyCensus printed when this guide was written. Your numbers can differ a little (dates, key ids, the policy version), the shape will not. Most of the output was recorded with 0.28 and 0.29; the parts new in 0.30 were recorded with 0.30. The parts new in 0.31 have commands and configuration only, because they read a live GitHub or GitLab, or open in GitLab. The demo scan in module 2 was recorded with 0.32.
- *Why it works this way* explains the design, so you can use the feature on your own estate. *Check yourself* has two or three questions. The answers are at the end of the module.

A few conventions:

| Written as | Means |
|---|---|
| `keycensus scan` | A command you type in a terminal |
| `lab.yml` | A file name |
| `<your value>` | Replace with your own value, without the angle brackets |
| *asset*, *finding* | A term defined in the glossary in module 1 |

## Module 1. What KeyCensus is

**What you will learn:** the problem KeyCensus solves, the words it uses, and the path from a key store to a report.

### The problem

Ask a security team three questions: how many keys and certificates do we have, where are they, and which application stops working if one is revoked. Most teams cannot answer. Keys live in HSMs, in Vault, in three cloud KMS services, on load balancers, in Kubernetes secrets, in files on servers and inside source code.

Two deadlines make the gap expensive:

| Driver | What it asks for | When |
|---|---|---|
| PCI DSS 4.0.1, requirement 12.3.3 | An inventory of the cryptographic cipher suites and protocols in use, reviewed at least once a year | In force since 31 March 2025 |
| NIST transition timelines (30 December 2026) | No new use of RSA, elliptic-curve and Diffie-Hellman cryptography, because a future quantum computer can break them. Small curves go first | P-256 and Ed25519 after 2027; RSA and P-384 after 2032 |

You cannot plan a migration for keys you have not counted. KeyCensus does the counting, grades what it finds, and keeps counting on a schedule.

### How a scan works

<div class="flow">
<div><b>1. Sources</b>Vault, HSMs, cloud KMS, files, TLS, SSH, VPN and OPC UA endpoints, code, Kubernetes...</div>
<div><b>2. Collectors</b>One per source type. Read only: list, describe, read.</div>
<div><b>3. Inventory</b>Every key, certificate, protocol and algorithm as an asset</div>
<div><b>4. Policy pack</b>Rules turn weak or risky assets into findings</div>
<div><b>5. Outputs</b>Report, CBOM, JSON, CSV, SARIF, metrics</div>
</div>

1. You list your **sources** in a YAML configuration file.
1. For each source, a **collector** connects and reads metadata: key type and size, creation date, whether rotation is on, whether the key can be exported, certificate expiry. It never reads key material and never changes anything.
1. Everything found becomes an **asset** in one inventory.
1. A **policy pack** grades each asset. A problem becomes a **finding** with a severity, an explanation, a fix and the compliance control it maps to.
1. KeyCensus writes the result in several formats, each for a different reader.

### Glossary

| Term | Meaning |
|---|---|
| Source | One place KeyCensus reads from, with a name you choose: `vault-prod`, `aws-org`, `app-certs` |
| Source type | The kind of source: `vault`, `aws-kms`, `pkcs11`, `pem`, `tls`, `code` and 18 more |
| Collector | The code that reads one source type. `keycensus collectors` lists them |
| Asset | One thing found: a key, a certificate, a protocol endpoint, or an algorithm used in code |
| Finding | A problem with an asset: "RSA-1024 is below the strong-cryptography minimum" |
| Severity | critical, high, medium, low or info. Critical and high: fix soon. Medium and low: plan it. Info: inventory records |
| Policy pack | A versioned YAML file of rules and thresholds. The built-in ones are `default`, `nist-pqc` and `cnsa` |
| Coverage | What a source managed to read: complete, partial or failed, and what it missed |
| Fix owner | Whose fix a finding is: yours, a public CA's, the OS vendor's or a product vendor's |
| CBOM | Cryptography Bill of Materials, a CycloneDX file that lists cryptographic assets, the way an SBOM lists software |
| Baseline | The `inventory.json` of an earlier scan, used to say what changed |

### Safe by design

KeyCensus is meant to be pointed at production key stores, so a few rules hold everywhere:

- Read only. Collectors use list, describe and read calls. The PKCS#11 collector reads public attributes of HSM keys, never their values.
- No secrets in the config file. A password or token is referenced by an environment variable, a file or a secret store such as Vault. Module 6 shows how.
- Least privilege. The `deploy/` folder of the repository has a policy or role for each source with only the read permissions it needs, and `keycensus doctor` names any that is missing.
- Honest coverage. A source that failed is reported as failed. Its keys from earlier scans are carried forward as "not observed", never silently dropped and never reported as fixed.

One thing can write to a system of yours, and it is opt-in: tickets in Jira or ServiceNow (module 14). KeyCensus never changes a key, a certificate or a server. Where it knows the fix, it writes down the commands for a person to run (module 16).

##### Check yourself

1. What is the difference between a source and a source type?
1. A collector cannot reach a key store today. What happens to the keys it found yesterday?
1. Where does a finding's severity come from?

**Answers.** 1. A source type is a kind of system (`vault`); a source is one instance of it in your config, with its own name and settings (`vault-prod`). 2. They stay in the inventory, marked as not observed, and their findings stay open. 3. From the policy pack used for the scan.

## Module 2. Install KeyCensus

**What you will learn:** the four ways to install KeyCensus, which one to pick, and how to check that it works.

### Pick a way

| Way | Pick it when | Command |
|---|---|---|
| pipx | You have Python 3.11 or later and want to choose extras | `pipx install "keycensus[all]"` |
| Homebrew | You are on macOS or Linux with Homebrew | `brew install flavioimbertdomingos/keycensus/keycensus` |
| Single-file binary | No Python on the machine | Download from the GitHub releases page |
| Container | Docker or Kubernetes | `ghcr.io/flavioimbertdomingos/keycensus`, or the Helm chart in `helm/` |

For this guide, use pipx. It puts KeyCensus in its own virtual environment so it cannot clash with other Python tools.

### Steps

#### Step 1. Install pipx, if you do not have it

```console
brew install pipx          # macOS
pipx ensurepath
```

On Debian or Ubuntu use `sudo apt install pipx`. Open a new terminal afterwards so the path change takes effect.

#### Step 2. Install KeyCensus with every extra

```console
pipx install "keycensus[all]"
```

The base package reads files, TLS, SSH, VPN and OPC UA endpoints, code, Certificate Transparency, Vault, CipherTrust, KeySafe 5 and Voltage. Cloud and HSM sources need an extra, a set of additional Python libraries:

| Extra | Adds |
|---|---|
| `aws` | AWS KMS (boto3) |
| `azure` | Azure Key Vault with default sign-in |
| `gcp` | Google Cloud KMS with default sign-in |
| `kubernetes` | Kubernetes secrets and cert-manager |
| `pkcs11` | HSMs over PKCS#11 |
| `adcs` | Microsoft AD CS over LDAP |
| `all` | All of the above |

If you forget one, `keycensus init` and `keycensus doctor` say which extra a source needs.

#### Step 3. Check the install

```console
keycensus --version
keycensus collectors
```

```output
keycensus, version 0.49.0
adcs               Microsoft AD CS: CA certificates and templates from AD (LDAP), issued certificates from certutil
atalla             Utimaco Atalla payment HSMs: MFK per unit, fleet consistency, self test, and the AKB key inventory
aws-kms            AWS KMS keys (incl. CloudHSM key stores); one account or every account and region in an Organization
...
vault              HashiCorp Vault Transit keys and PKI certificates
voltage            OpenText Voltage SecureData key inventory export (JSON/CSV, file or URL)
windows-certstore  Windows certificate stores, with each private key's provider and export policy
```

`collectors` lists every source type this build knows. You will use these names in the `type:` field of each source.

#### Step 4. Get the repository for the labs

The labs use the demo stack and sample files from the repository:

```console
git clone https://github.com/FlavioImbertDomingos/keycensus.git
cd keycensus
```

Run every later command from this folder unless a step says otherwise.

**Binary on macOS.** A binary downloaded with a browser is quarantined by Gatekeeper. Remove the flag with `xattr -d com.apple.quarantine <file>`, or install with Homebrew, which does not set it. Each release binary carries a build provenance attestation: `gh attestation verify <file> --repo FlavioImbertDomingos/keycensus` proves it was built by the project's release workflow.

##### Check yourself

1. You need to scan AWS KMS and a Thales Luna HSM. Which extras do you need?
1. Which command lists the source types you can use in a config?

**Answers.** 1. `aws` and `pkcs11`, so `pipx install "keycensus[aws,pkcs11]"`. The Luna client library from Thales must also be installed on the machine. 2. `keycensus collectors`.

## Module 3. Lab 1: the demo in Docker

**What you will learn:** how to start the demo stack, where the report and other outputs are, and how to run a scan by hand inside the container.

The demo starts six things with one command: KeyCensus itself running as a service, a real HashiCorp Vault in development mode, a SoftHSM token (a software HSM with the real PKCS#11 interface), moto (an AWS API emulator), a mock Voltage export with an HTTPS port, and a folder of deliberately flawed certificate files. The code paths are real; only the back ends are stand-ins.

### Steps

#### Step 1. Start Docker

Open Docker Desktop and wait until it says it is running. On Linux, make sure the Docker service is up.

#### Step 2. Start the demo

```console
docker compose up -d
```

The first run builds two images from the repository and takes a few minutes. Later runs take seconds. Vault starts and is seeded with keys, the SoftHSM token is created and the AWS emulator is filled.

#### Step 3. Open the report

After about a minute, open http://localhost:9742/report.html in a browser.

| What | Address |
|---|---|
| HTML report | http://localhost:9742/report.html |
| CBOM | http://localhost:9742/cbom.json |
| Inventory | http://localhost:9742/inventory.json |
| Prometheus metrics | http://localhost:9742/metrics |
| Vault web UI (token `root`) | http://localhost:8200 |

The KeyCensus container rescans every two minutes, so the report stays current while you change things.

#### Step 4. Run a scan by hand

```console
docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out
```

`docker compose exec keycensus` runs a command inside the container named `keycensus`. The rest is a normal scan: `-c` is the config file, `-o` the output folder. The end of the output looks like this:

```output
assets:   49  (key=31, certificate=13, protocol=5)
sources:  7/7 complete, 0 partial, 0 failed
findings: critical=1, high=8, medium=18, low=40, info=53

9 problems to fix now. 1 critical and 8 high. Most serious: Certificate has EXPIRED (legacy.batch);
RSA-1024 is below the strong-cryptography minimum (old.reporting, and 1 more like it); Private key file
is readable by every account on the host (orphan-rsa.key).

  [critical] legacy.batch — Certificate has EXPIRED
  [high    ] old.reporting — RSA-1024 is below the strong-cryptography minimum
  [high    ] orphan-rsa.key — Private key file is readable by every account on the host
  [high    ] plant:4840 — OPC UA server accepts sessions with no security and no sign-in
  [high    ] plant:4840 — OPC UA server offers deprecated Basic256
```

#### Step 5. Optional: Prometheus and Grafana

```console
docker compose --profile monitoring up -d
```

Grafana is then at http://localhost:3000 (user and password `admin`) with a ready dashboard: findings, post-quantum readiness, scan coverage, recent changes, certificate expiry and key age.

#### Step 6. If a port is taken

Every published port can move. Copy `.env.example` to `.env` and change the one that clashes, or set it on the command line:

```console
KMS_PORT=5051 VAULT_PORT=8201 docker compose up -d
```

Only the port on your machine moves; the services still talk to each other on their usual ports.

### What the demo contains

| Source | What it is | Findings you will see |
|---|---|---|
| `softhsm` | A real PKCS#11 token with 8 keys | 3DES, RSA-1024, an extractable key-encrypting key, quantum-vulnerable RSA and EC |
| `vault` | A real Vault dev server with Transit keys and a PKI mount | Exportable key, rotation off, short-lived certificate, AES-128 |
| `fake-aws` | moto, an AWS API emulator that boto3 cannot tell apart from AWS | Rotation disabled, a disabled key, quantum-vulnerable signing keys |
| `voltage` | A mock export in Voltage's inventory format | Rotation overdue, 3DES, software-only keys |
| `app-certs` | A folder of flawed PEM files | Expired certificate, one expiring soon, RSA-1024, an orphan private key |
| `edges` | The mock's HTTPS port, scanned like any TLS endpoint | Self-signed, expiring, hybrid post-quantum key exchange |

### Stopping and resetting

```console
docker compose stop          # stop, keep everything
docker compose down          # remove the containers
docker compose down -v       # also remove the stored scan results
```

Vault runs in development mode and keeps its data in memory: after `down`, the next `up` seeds it again from scratch. That makes it easy to reset a lab.

##### Check yourself

1. How often does the demo container rescan?
1. Which command runs a scan inside the container and writes to `/out` ?
1. You changed something in Vault by mistake and want the original seed back. What do you run?

**Answers.** 1. Every two minutes (the `KEYCENSUS_INTERVAL` setting). 2. `docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out`. 3. `docker compose down` then `docker compose up -d`: the dev Vault starts empty and is seeded again.

## Module 4. Read the report

**What you will learn:** what each section of `report.html` tells you, in the order a reader meets it.

The report is one self-contained HTML file. It opens with plain words for a manager and gets more detailed as you scroll, ending with the full asset list for an engineer or an auditor.

From 0.48 the report has **What to fix, step by step**, right under the summary. Findings that repeat are one step with a line for every place, so an old OpenSSL in twenty Docker images is one job with twenty rows, each with its servers, the containers that use it, and what to do for that image, with the commands when it is a Compose service. keycensus runs none of them.

![The top of the report: the executive summary, then the first steps of what to fix.](img/report-top.png)

### The sections, top to bottom

| Section | What it answers |
|---|---|
| Executive summary | Four short paragraphs. Fix now: the critical and high findings that are yours. Plan ahead: how much uses quantum-vulnerable cryptography and where to start. Already done: what is already in good shape. Checked: whether every source was scanned in full |
| What to fix, step by step | The to-do list, in order: one step per problem, one line per place, with what to do and, for Docker Compose services, the commands |
| At a glance | Counts: distinct assets, findings by severity (the ones you can fix, with "+N for others to fix" underneath), quantum-vulnerable assets, sources complete |
| Post-quantum readiness | How many keys and endpoints fall due at each NIST date: now, 2027 small curves, 2030 key establishment, 2031 signatures, 2032 disallowed |
| PCI DSS scope | The protocols, cipher suites and keys of applications tagged as carrying card data |
| Findings | Every finding, most severe first, each with what is wrong, why it matters, what to do and the control it maps to |
| Compliance controls touched | Which PCI DSS and NIST controls the findings map to |
| Assets | The full inventory, with filters |
| Seen in more than one place | The same key or certificate found in several sources, for example a private key copied to two servers |
| Relationships, Observed use | Who may use a key (grants and policies) and who actually called it (audit logs) |
| Applications | Each application, its keys, its worst finding and its owner |
| Migration order | Applications in the order to move them to post-quantum cryptography, and whether swapping each one's algorithms is a code change or a configuration change (0.30, module 10) |
| Link an asset to its application | A helper that writes the config lines for keys nobody claims |
| Sources | Each source's status, what it reached and what it missed |
| Ignored lines, Calls the code scan could not read | Lines in code marked to be ignored, and crypto calls whose algorithm could not be read (from 0.29) |

![What to fix, for two servers: five Docker images in one step, each with its own line, and the commands for the ones that are a Compose service.](img/what-to-fix.png)

![Findings, most severe first. Each one names the asset, the source and the control.](img/report-findings.png)

### How to read one finding

Take this one from the lab:

```output
[high] old.reporting — RSA-1024 is below the strong-cryptography minimum
```

- `high` is the severity from the policy pack.
- `old.reporting` is the asset, here a certificate's common name.
- The title says what is wrong. In the report and in `inventory.json` the finding also carries:

```output
"detail":      "old.reporting: PCI DSS strong cryptography requires RSA/DSA/DH ≥ 2048, ECC ≥ 224, AES ≥ 128 bits."

"remediation": "Generate a replacement key of adequate size and retire this one."
"controls":    ["PCI-DSS-4.0:3.7.1", "PCI-DSS-4.0:3.5.1", "NIST-SP-800-131A"]
"fix_owner":   "you"
```

Each finding also records its fix owner. A weak root in the operating system's trust store is the OS vendor's to fix, so it is counted apart from yours instead of burying the findings you can act on.

### The other outputs

| File | For whom | What to do with it |
|---|---|---|
| `report.html` | People | Read it, attach it to a review |
| `inventory.json` | Scripts and other KeyCensus commands | Everything, including the raw fields each source returned. `diff`, `triage`, `pqc-plan`, `tickets` and `mcp` read it |
| `cbom.json` | Auditors, Dependency-Track, migration tools | The CycloneDX CBOM, schema-validated |
| `inventory.csv` | Spreadsheets and GRC uploads | One row per asset |
| `keycensus.sarif` | GitHub code scanning and similar | Only with `-f sarif`; findings at file and line |
| `review.md` | Pull and merge requests | Only with `--baseline`: what a change adds and removes, for a comment (0.30, module 11) |
| `gl-sast-report.json` | GitLab merge requests and the vulnerability report | Only with `-f gitlab-sast`: code findings at file and line, the way SARIF works on GitHub (0.31, module 11) |

##### Check yourself

1. Where in the report do you look first to know whether the scan saw everything?
1. Which file do the other KeyCensus commands read?
1. An expired certificate in the operating system's trust store shows up. Is it counted with your findings?

**Answers.** 1. Checked in the executive summary, then the Sources section for details. 2. `inventory.json`. 3. No. Its fix owner is the OS vendor, so it is listed apart and shown as "+N for others to fix".

## Module 5. Lab 2: your own configuration

**What you will learn:** how to write a configuration, check it, test every source, and run a scan from your own machine. From here on you run KeyCensus with pipx on your machine, and the demo containers play the part of your key stores.

### Steps

#### Step 1. Let `init` write a first config

`init` asks which sources you run and the few settings each needs, writes the file and tests every source. With `-s` you name the source types and skip the questions; with `-y` it takes every default:

```console
export VAULT_ADDR=http://localhost:8200
export VAULT_TOKEN=root
keycensus init -s vault -s pem -y --no-scan -o first.yml
```
```output
wrote first.yml
Testing each source (keycensus doctor):
2 source(s): 2 complete, 0 partial, 0 failed
vault (vault): complete, 10 asset(s), 0.03s
  reached     mounts: 2 expected, 2 scanned
              items: 10 expected, 10 scanned
  ok          nothing to change
next: keycensus scan -c first.yml -o ./out
```

Open `first.yml`. It is short:

```console
policy: default
sources:
  # HashiCorp Vault Transit keys and PKI certificates
  - name: vault
    type: vault
    url: http://localhost:8200
    token_env: VAULT_TOKEN
  #   Policy to grant: deploy/vault/keycensus-policy.hcl
  - name: files
    type: pem
    paths: [.]
```

**Why it works this way.** `init` never asks for a secret and never writes one. For the Vault token it wrote `token_env: VAULT_TOKEN`: the name of the environment variable that holds the token. The token itself stays in your shell. This is the rule for every credential in KeyCensus (module 7).

#### Step 2. Copy the demo's certificate files

The flawed certificates are generated inside the demo container. Copy them out:

```console
docker compose cp keycensus:/app/demo/certs ./lab-certs
```

#### Step 3. Write the lab configuration

Create `lab.yml` in the repository folder with this content. It points at the demo containers through the ports they publish on your machine:

```console
policy: default
sources:
  - name: vault                     # a name you choose; it appears in every report
    type: vault                     # the collector to use
    url: http://localhost:8200
    token_env: VAULT_TOKEN          # read the token from this environment variable
  - name: fake-aws
    type: aws-kms
    region: us-east-1
    endpoint_url: http://localhost:5050   # only for the emulator; leave it out for real AWS
  - name: app-certs
    type: pem
    paths: [./lab-certs]
  - name: edges
    type: tls
    endpoints: ["localhost:8443"]
  - name: payments-repo
    type: code
    paths: [./tests/fixtures/code-sample]
```

The AWS emulator accepts any credentials, but boto3 wants some to be set:

```console
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
```

#### Step 4. Validate the file

```console
keycensus validate -c lab.yml
```

```output
ok  vault (vault)
ok  fake-aws (aws-kms)
ok  app-certs (pem)
ok  edges (tls)
ok  payments-repo (code)
policy: default@2026.12.5 (builtin:default)
```

`validate` checks that the YAML parses, that every source type exists, that required options are there and that no secret is written inline where it is refused. It does not connect to anything, so it is safe to run in a pull request that changes the config.

#### Step 5. Test every source with `doctor`

```console
keycensus doctor -c lab.yml
```

```output
5 source(s): 5 complete, 0 partial, 0 failed
vault (vault): complete, 10 asset(s), 0.07s
  reached     mounts: 2 expected, 2 scanned
              items: 10 expected, 10 scanned
  ok          nothing to change
fake-aws (aws-kms): complete, 7 asset(s), 0.35s
  reached     regions: 1 expected, 1 scanned
              keys: 7 expected, 7 scanned
  ok          nothing to change
...
```

`doctor` runs each source and explains what it reached. Now break one on purpose to see what a problem looks like. Use a wrong token for Vault:

```console
VAULT_TOKEN=wrong keycensus doctor -c lab.yml -s vault
```

```output
vault (vault): failed, 0 asset(s), 0s
  failed      source
              RuntimeError: GET sys/mounts -> 403: {"errors":["2 errors occurred: * permission
              denied * invalid token "]}
              The source produced nothing; its assets from earlier scans are carried forward as not
              observed and their findings stay open.
              fix: grant read on sys/mounts, or list the mounts in transit_mounts and pki_mounts
              file: deploy/vault/keycensus-policy.hcl
```

Each problem comes with a fix and the file in the repository's `deploy/` folder that grants the missing permission. That is the first place to look whenever a source fails.

#### Step 6. Run the scan

```console
keycensus scan -c lab.yml -o out
```

```output
wrote out/inventory.json
wrote out/cbom.json
wrote out/inventory.csv
wrote out/report.html
assets:   46  (key=15, certificate=11, protocol=1, algorithm=19)
sources:  5/5 complete, 0 partial, 0 failed
findings: critical=1, high=8, medium=13, low=35, info=12
policy: default@2026.12.5
9 problems to fix now. 1 critical and 8 high. Most serious: Certificate has EXPIRED (legacy.batch);
RSA-1024 is below the strong-cryptography minimum (old.reporting, and 1 more like it); Private key file
is readable by every account on the host (orphan-rsa.key).
quantum:  16 of 24 keys and certificates (66.7%) use quantum-vulnerable algorithms.
  now             1 keys/certs  Broken or disallowed crypto
  2030-12-31      3 keys/certs  Post-quantum key establishment
  2031-12-31     15 keys/certs (2 CA)  Post-quantum signatures
  2035-12-31     18 keys/certs (2 CA)  Classical public-key crypto disallowed
  [critical] legacy.batch — Certificate has EXPIRED
  [high    ] old.reporting — RSA-1024 is below the strong-cryptography minimum
  [high    ] orphan-rsa.key — Private key file is readable by every account on the host
  [high    ] 3DES-168 in code-sample — 3DES is a broken or deprecated algorithm
  [high    ] AES-128/ECB in code-sample — AES in ECB mode
  ...
```

The output above was recorded before 0.47. From 0.47 the list has a 2027-12-31 row for curves under 384 bits (P-256, Ed25519), its last row is 2032-12-31, and signatures on those curves are medium findings, so your counts differ.

Open `out/report.html` in your browser.

### The parts of a configuration

| Block | Required | What it holds |
|---|---|---|
| `policy:` | no | The policy pack: `default`, `nist-pqc` or a file path (module 9). Default: `default` |
| `sources:` | yes | The list of sources |
| `secrets:` | no | How KeyCensus logs in to a secret store for its own credentials (module 7) |
| `applications:` | no | Which application uses which keys, its owner and risk (module 10) |
| `serve:` | no | Port, sign-in and TLS for `keycensus serve` (module 12) |
| `signing:` | no | The key that signs each scan's outputs (module 13) |
| `audit:` | no | Where the hash-chained audit log goes (module 13) |
| `notifications:`, `changes:` | no | Webhooks and the urgency of each kind of change (module 12) |
| `tickets:` | no | Jira or ServiceNow (module 14) |
| `proposals:` | no | Fix proposals, from 0.40 (module 16) |
| `agent:`, `server:` | no | Agents in each network zone and the central server, from 0.42 (module 12) |
| `ui:` | no | The web UI with roles, from 0.44 (module 17) |

Every source has a `name` and a `type`, plus the options of its type. Two options you will use often:

| Option | Meaning |
|---|---|
| `tags: {env: prod, owner: crypto-team}` | Labels copied onto every asset of the source. Works on every source type |
| `hardware_backed: true` | Tell KeyCensus the keys live in hardware when it cannot see that itself (Vault, Voltage, CipherTrust, KeySafe 5, PKCS#11, AD CS, files) |

To skip a source for a while, comment it out with `#`, or run only some sources with `keycensus doctor -s <name>`.

##### Check yourself

1. What is the difference between `validate` and `doctor` ?
1. Where would you look to find which Vault permission a failed source is missing?
1. Why does the config say `token_env: VAULT_TOKEN` instead of the token?

**Answers.** 1. `validate` checks the file without connecting; `doctor` runs each source and explains what it reached and what it missed. 2. In `doctor`'s output: the fix line and the file in `deploy/`. 3. So the token never sits in a file that gets copied, committed or backed up.

## Module 6. Lab 3: Vault as a source

**What you will learn:** what KeyCensus reads from Vault, the policy it needs, and how a rescan with a baseline shows what changed.

KeyCensus reads two kinds of thing from Vault: Transit keys (Vault's encryption-as-a-service keys) and PKI certificates (certificates issued by Vault's PKI engine). For each Transit key it reads the type, every version's creation time, whether automatic rotation is on, whether the key can be exported, and which Vault policies grant use of it.

### The Vault commands in these labs

The demo's Vault runs in a container named `vault`. The Vault command-line tool is inside it, so you do not need to install it. Define a shell function for this session:

```console
vault() { docker exec -i -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root vault vault "$@"; }
vault status
```

If you have the Vault CLI installed, use it instead, with `VAULT_ADDR=http://localhost:8200` and `VAULT_TOKEN=root` exported.

### Steps

#### Step 1. Look at what the demo put in Vault

```console
vault list transit/keys
vault read transit/keys/payments-dek
```

You will see seven Transit keys, among them `payments-dek` (AES-256 with rotation every 30 days) and `legacy-rsa` (RSA-2048, exportable).

#### Step 2. Keep the current scan as a baseline

```console
cp -r out before
```

A baseline is an earlier `inventory.json`. With it, KeyCensus says what changed between two scans.

#### Step 3. Make two changes in Vault

Add an exportable RSA key, and switch off rotation on the payments key:

```console
vault write -f transit/keys/reports-rsa type=rsa-2048 exportable=true
vault write transit/keys/payments-dek/config auto_rotate_period=0
```

#### Step 4. Rescan with the baseline

```console
keycensus scan -c lab.yml -o out --baseline before/inventory.json
ls out
```

```output
cbom.json  changes.json  diff.json  diff.md  inventory.csv  inventory.json  report.html
```

With `--baseline`, the scan also writes `diff.json` and `diff.md` (everything that changed) and `changes.json` (each change with a kind and an urgency).

#### Step 5. Read the changes

```console
keycensus changes before/inventory.json out/inventory.json
```

```output
PAGE (1):
  [rotation-disabled] vault/payments-dek rotation DISABLED
      why: Automatic rotation was turned off. Nothing breaks today; the cryptoperiod quietly becomes unbounded.

DIGEST (6):
  [asset-added] vault/reports-rsa appeared (RSA-2048)
  [finding-new] new low finding on payments-dek: Automatic rotation is available but switched off
  [finding-new] new medium finding on reports-rsa: Key is marked exportable / extractable
  [finding-new] new medium finding on reports-rsa: RSA-2048 protects confidentiality and is quantum-vulnerable
  [finding-new] new low finding on reports-rsa: Automatic rotation is available but switched off
  [finding-new] new low finding on reports-rsa: Key material lives in software, not an HSM
```

**Why it works this way.** A finding says the estate is in a bad state. The question an on-call engineer needs answered is different: did it get worse since the last scan? Turning off rotation on a payment key is a page: someone should look today. A new key appearing is a digest item: worth reading, not worth waking anyone. `keycensus changes --kinds` lists every kind of change, and module 12 shows how to send pages to Slack or Teams.

#### Step 6. Put rotation back

```console
vault write transit/keys/payments-dek/config auto_rotate_period=720h
```

### The Vault policy KeyCensus needs

On a real Vault, give KeyCensus a token whose policy only lists and reads. The repository has it in `deploy/vault/keycensus-policy.hcl`:

```console
path "sys/mounts"         { capabilities = ["read"] }   # find Transit and PKI mounts
path "transit/keys"       { capabilities = ["list"] }
path "transit/keys/*"     { capabilities = ["read"] }   # metadata only; never encrypt, decrypt or export
path "pki/certs"          { capabilities = ["list"] }
path "pki/cert/*"         { capabilities = ["read"] }
path "sys/policies/acl"   { capabilities = ["list"] }   # who may use each key
path "sys/policies/acl/*" { capabilities = ["read"] }
```

Load it with `vault policy write keycensus deploy/vault/keycensus-policy.hcl`. Repeat the Transit and PKI blocks for each mount you scan if they are not at the default paths, or list them in the source with `transit_mounts:` and `pki_mounts:`.

### All the Vault source options

```console
- name: vault-prod
  type: vault
  url: https://vault.example.com:8200
  token_env: VAULT_TOKEN              # or token_file, token_vault ... (module 7)
  namespace: payments                 # Vault Enterprise, optional
  transit_mounts: [transit]           # default: found through sys/mounts
  pki_mounts: [pki_int]               # default: found through sys/mounts
  verify_tls: /config/corp-ca.pem     # true, false, or a CA file
  hardware_backed: false              # true if Transit uses managed keys or an HSM seal
```

##### Check yourself

1. Which two Vault engines does the `vault` source read?
1. What does `--baseline` add to a scan's outputs?
1. Why is "rotation disabled" a page and "asset added" only a digest?

**Answers.** 1. Transit (keys) and PKI (certificates). 2. `diff.json`, `diff.md` and `changes.json`: what changed and how urgent each change is. 3. Losing rotation on an existing key silently weakens it and is rarely intended; a new key is normal and only needs review.

## Module 7. Lab 4: Vault as KeyCensus's own secret store

**What you will learn:** how KeyCensus gets the passwords and tokens it needs without any of them in the config file, and how to set up a Vault AppRole for it.

KeyCensus needs credentials to read your key stores: an HSM PIN, a CipherTrust password, an AD CS bind password, a Vault token. Module 6 used Vault as a source. Here Vault is something else: the place KeyCensus fetches its own credentials from.

### Where a credential can come from

Every option that holds a secret (`pin`, `password`, `token`, `client_secret` and others) can point somewhere instead. Take a password:

| Write | KeyCensus reads the value from |
|---|---|
| `password_env: VOLTAGE_PASSWORD` | an environment variable |
| `password_file: /run/secrets/voltage` | a file (the trailing newline is removed) |
| `password_vault: secret/data/keycensus/voltage#password` | Vault KV, the field after `#` |
| `password_aws_secret: arn:aws:secretsmanager:...#password` | AWS Secrets Manager |
| `password_azure_secret: https://kv.vault.azure.net/secrets/x` | Azure Key Vault |
| `password_gcp_secret: projects/acme/secrets/x` | Google Secret Manager |
| `password: ...` | inline, the last resort |

Values are cached for five minutes and never logged. The audit log records the reference (for example `password_vault=secret/data/keycensus/voltage#password`), never the value.

### What AppRole is

AppRole is Vault's login method for machines. It has two parts:

- a role ID, which says which role is logging in. It is an identifier, not a secret.
- a secret ID, which proves it. This is the secret part.

KeyCensus logs in with both and gets a short-lived Vault token (20 minutes) whose only policy reads `secret/data/keycensus/*`. It renews the token by logging in again when needed.

### Steps

#### Step 1. Run the setup script inside the Vault container

The repository's `deploy/vault/keycensus-approle.sh` does the one-time setup a Vault administrator would do: it enables AppRole, writes the `keycensus-secrets` policy, creates the role and writes the role ID and a secret ID. Copy it into the container and run it there:

```console
docker cp deploy/vault vault:/tmp/deploy
docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root -e OUT=/tmp \
  -e POLICIES=keycensus-secrets,keycensus vault sh /tmp/deploy/keycensus-approle.sh
```

```output
Success! Enabled approle auth method at: approle/
Success! Uploaded policy: keycensus-secrets
Success! Uploaded policy: keycensus
Success! Data written to: auth/approle/role/keycensus
wrote /tmp/role-id and /tmp/secret-id.wrapped (unwrap within 10m)
```

#### Step 2. Get the role ID and a secret ID

The script made a wrapped secret ID, which is the right choice for production (see the box below). For a lab on your laptop, take the role ID and ask Vault for a plain secret ID:

```console
mkdir -p lab-vault
docker cp vault:/tmp/role-id lab-vault/role-id
vault write -f -field=secret_id auth/approle/role/keycensus/secret-id > lab-vault/secret-id
chmod 400 lab-vault/secret-id
```

#### Step 3. Store a credential in Vault

The mock Voltage service wants a password. Put it in Vault where the policy lets KeyCensus read it:

```console
vault kv put secret/keycensus/voltage password=changeme
```

#### Step 4. Tell KeyCensus how to log in, and where the password is

Add a `secrets:` block at the top of `lab.yml`, and a Voltage source that reads its password from Vault:

```console
secrets:
  vault:
    url: http://localhost:8200
    auth: approle
    role_id_file: ./lab-vault/role-id
    secret_id_file: ./lab-vault/secret-id
sources:
  # ... the sources you already have ...
  - name: voltage
    type: voltage
    url: http://localhost:8800/inventory.json
    username: monitor
    password_vault: secret/data/keycensus/voltage#password
```

#### Step 5. Scan

```console
keycensus scan -c lab.yml -o out
```

```output
sources:  6/6 complete, 0 partial, 0 failed
  - voltage (voltage): 7 assets
```

The password reached the Voltage source, and it is nowhere in `lab.yml`, your shell history or the logs.

**Wrapped secret IDs, and the error you will meet.** In production, the setup script hands over a response-wrapping token instead of the secret ID: a one-time envelope that expires in 10 minutes. With `secret_id_wrapped: true`, KeyCensus opens it at its first login and keeps the secret ID in memory. If two processes try the same envelope, the second fails:

```output
ConfigError: Vault unwrap of the approle secret_id -> 400: wrapping token is not valid or does not exist
(a wrapping token works once and expires: a used or expired one means a fresh secret ID is needed, and an
unexpected 'already used' can mean someone else unwrapped it)
```

Expected when you rerun commands by hand with one wrapped file: deliver a fresh one. Unexpected on a server that has just started: someone else may have opened it, so treat it as an incident.

### Other ways to log in to Vault

| Where KeyCensus runs | Use |
|---|---|
| A VM or a CI runner | `auth: approle`, as above. Add `CIDR=10.20.0.0/24` to the script to bind the secret ID to the scanner's network |
| Kubernetes | `auth: kubernetes, role: keycensus`. The pod's service account is the credential; the Helm chart sets it up |
| A host with Vault Agent | `auth: token, token_file: /run/vault-agent/token`. KeyCensus rereads the file when Vault rejects the token |
| Your shell, for a one-off scan | `auth: token, token_env: VAULT_TOKEN` |

##### Check yourself

1. Which part of an AppRole login is the secret: the role ID or the secret ID?
1. What does `password_vault: secret/data/keycensus/voltage#password` mean?
1. You see "wrapping token is not valid" on a production server right after it started. What do you do?

**Answers.** 1. The secret ID. 2. Read the field `password` from the KV v2 secret at `secret/keycensus/voltage`. 3. Treat it as a possible incident: someone else may have unwrapped the token. Revoke the secret ID, issue a new one, and find out who used it.

## Module 8. Change the configuration: add your real sources

**What you will learn:** how to add each kind of source, what permission each needs, and a routine for changing a configuration safely.

### The routine for every change

Whatever you add or change, follow the same five steps. They catch almost every mistake before it reaches a scheduled scan:

1. Edit the YAML. Start from the source's block in `config/keycensus.example.yml`, which has every option of every source type with a comment.
1. Validate: `keycensus validate -c keycensus.yml`. Catches typos, unknown types and missing options.
1. Grant the permission: the source's file in `deploy/` (IAM role, Vault policy, Kubernetes RBAC...).
1. Doctor the one source: `keycensus doctor -c keycensus.yml -s <name>`. Fix what it names.
1. Scan, ideally with `--baseline` so you see exactly what the new source added.

### Source recipes

Each recipe is the block to paste under `sources:`. Credentials are always referenced, never written in.

#### HSMs over PKCS#11 (Thales Luna, Entrust nShield, Utimaco, CloudHSM, YubiHSM)

```console
- name: luna-payments
  type: pkcs11
  module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so   # the vendor's client library
  token_label: payments-partition
  pin_vault: secret/data/keycensus/luna-payments#pin
```

Run KeyCensus on a machine where the vendor's client is installed and configured. A crypto-officer or read-only partition role is enough: KeyCensus reads public attributes (label, type, size, whether the key is extractable or sensitive), never key values. Needs the `pkcs11` extra.

Each token also shows up as an asset of its own, named for its label, model and firmware. It records the firmware, hardware and library versions, and which post-quantum mechanisms the token offers (ML-KEM, ML-DSA, SLH-DSA, HSS, XMSS). A token that offers none gets `hsm-no-pqc-mechanisms`, the question to take to the vendor before its RSA and EC keys have to move. Each key also records whether it was generated on the token and has never left it.

#### AWS KMS, one account or the whole organization

```console
- name: aws-prod
  type: aws-kms
  region: us-east-1
  profile: prod                     # optional; default is the normal AWS credential chain
- name: aws-org                     # every account in the Organization, every enabled region
  type: aws-kms
  organization: true
  regions: all
  member_role: KeycensusReadOnly    # assumed in each member account
```

IAM: `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `kms:ListAliases`, `kms:ListResourceTags`. For an organization, deploy `deploy/aws/keycensus-member-role.yaml` to every member account with a CloudFormation StackSet. One account without the role is logged and skipped; it does not hide the others.

#### Azure Key Vault and Google Cloud KMS

```console
- name: azure-all                   # every Key Vault and Managed HSM in every subscription
  type: azure-keyvault
  discover: true
- name: gcp-all                     # every project you can see
  type: gcp-kms
  discover: true
```

Both use the cloud's default sign-in (a managed identity or workload identity on a cloud VM, your CLI login on a laptop). Needs the `azure` or `gcp` extra.

#### Kubernetes and cert-manager

```console
- name: prod-cluster
  type: kubernetes
  context: prod                     # default: in-cluster service account, else $KUBECONFIG
  namespaces: []                    # empty: every namespace
  cert_manager: true                # Certificates, Issuers, ClusterIssuers
  find_consumers: true              # the pods and ingresses that use each secret
```

Grant `deploy/kubernetes/keycensus-reader.yaml` (read on secrets, pods, ingresses and cert-manager resources). Needs the `kubernetes` extra.

#### Microsoft AD CS

```console
- name: corp-pki
  type: adcs
  ldap_url: ldaps://dc01.corp.example.com
  username: svc-keycensus@corp.example.com
  password_env: ADCS_LDAP_PASSWORD
```

Reads CA certificates and certificate templates from Active Directory, and flags templates that allow weak keys. Needs the `adcs` extra.

#### Load balancers: F5 BIG-IP and NetScaler

```console
- name: lb-dc1
  type: f5-bigip
  url: https://bigip-dc1.example.com
  username: keycensus
  password_vault: secret/data/keycensus/f5#password
- name: adc-dc1
  type: netscaler
  url: https://adc-dc1.example.com
  username: keycensus
  password_env: NETSCALER_PASSWORD
```

Each certificate comes with the virtual servers that serve it, which answers "what breaks if this certificate expires?". Use a read-only (guest or auditor) account.

#### Files on servers

```console
- name: app-certs
  type: pem                         # `files` is the same
  paths: [/etc/ssl/app, /opt/kafka/config, /etc/ssh, /etc/wireguard]
  keystore_passwords: [{password_env: KAFKA_KEYSTORE_PASSWORD}]
```

Reads PEM and DER certificates and keys, PKCS#12, JKS and JCEKS keystores, SSH keys and certificates. It also flags private keys that every account on the host can read.

From 0.32 it also reads WireGuard configuration files (`wg0.conf` and the other files wg-quick uses). Each tunnel becomes an asset with its peers and whether each one has a preshared key. WireGuard is always Curve25519, so every tunnel gets the quantum key exchange finding; the advice says which peers lack a `PresharedKey`, the symmetric layer WireGuard mixes into the handshake. The interface's private key, held in the clear in the file, gets the usual file checks. Neither it nor any preshared key is kept.

From 0.34 it also reads OpenPGP key files: armored and binary exports (`*.asc`, `*.gpg`, `*.pgp`), keyrings (`pubring.gpg`, `secring.gpg`, `trustedkeys.gpg`) and GnuPG keyboxes (`pubring.kbx`). Each primary key and subkey is an asset with its algorithm, size or curve, fingerprint, user IDs, what it may do (certify, sign, encrypt, authenticate), expiry and revocation. For an exported secret key only one byte is read, the one that says whether a passphrase protects it; a key with none gets the same findings as any private key file in the clear. Add `~/.gnupg` or a release-signing folder to `paths` to include them.

From 0.36 it also reads OpenVPN configurations: client profiles (`*.ovpn`, with their certificates and key inline) and the server and client files under `/etc/openvpn`. Each is a tunnel asset with its data channel ciphers, TLS groups, minimum TLS version, compression and whether `tls-auth` or `tls-crypt` protects the control channel. Each static key (`ta.key`, an inline `<tls-crypt>`) is an asset recorded by a digest, never the key, so one key shared by a hundred client profiles shows up as one value. A profile that pins `tls-groups` to classical groups gets the quantum key exchange finding; BF-CBC, `auth MD5`, TLS 1.0, compression or static-key mode get `openvpn-weak-setting`.

#### TLS, SSH and LDAP endpoints you know about

```console
- name: edges
  type: tls
  endpoints: ["api.example.com:443", "ldap://dc01.corp.example.com"]   # ldap:// is StartTLS on 389
  probe_legacy: true                # also test whether old TLS versions are accepted
  probe_quic: true                  # 0.32: also what HTTP/3 clients get over QUIC, same UDP port
```

From 0.29, an endpoint that answers a TLS 1.3 offer with TLS 1.2 gets `tls13-not-offered` (info): it cannot use hybrid ML-KEM key exchange, which exists only in TLS 1.3. A certificate whose chain includes a publicly trusted P-256 CA key gets `chrome-p256-ca`, which names each client that will reject it and when: Windows for P-256 roots from 2027-02-23, Chrome, Edge, Firefox and Apple from 2027-03-15. It is high now and critical from the first of those dates that applies.

HTTP/3 runs TLS 1.3 inside QUIC, over UDP, and is often configured apart from TLS on TCP, so a site can be migrated on one path and not the other. With `probe_quic` (0.32), KeyCensus reads the server's first QUIC packets, whose keys anyone can derive, and records the key exchange HTTP/3 clients get as a second asset, `host:port/udp`. When TCP and QUIC disagree, one hybrid and one classical, the host gets `quic-key-exchange-differs` (medium). The demo's `web:8444` shows the common case: TCP migrated, HTTP/3 still on x25519.

From 0.35, endpoints carry CPE 2.3 names for the software behind them, so a finding can be matched with the vulnerability data your team already uses: an SSH banner such as `OpenSSH_9.2p1 Debian-2+deb12u3` becomes `cpe:2.3:a:openbsd:openssh:9.2:p1:...` and `cpe:2.3:o:debian:debian_linux:12:...`, and F5 and NetScaler appliances are named with their versions. Add `probe_http: true` to read the web server's `Server` header too (one `HEAD /` per endpoint). A product KeyCensus does not recognise gets no name rather than a guessed one. The names are in the inventory as `extra.cpe` and in the CBOM as each component's `cpe`.

#### DTLS: TLS over UDP (0.36)

```console
- name: udp-services
  type: dtls
  endpoints: ["sbc.example.com:5061", "vpn.example.com"]   # UDP; the port defaults to 443
```

VoIP and WebRTC calls, the fast path of OpenConnect and AnyConnect VPNs, and CoAP on IoT gateways all use DTLS, the UDP version of TLS, and migration plans that cover TLS often miss it. KeyCensus sends the ClientHello a current client would, answers the server's cookie, and records the version, cipher suite and key exchange group, X25519MLKEM768 included for DTLS 1.3 servers, plus the DTLS 1.2 certificate and whether DTLS 1.0 is still accepted. The TLS findings apply. Hybrid key exchange needs DTLS 1.3, which OpenSSL has had since 4.1, so a DTLS 1.2 service gets `tls13-not-offered`. In a `network` scan, mark the UDP port `dtls` (`443/udp: dtls` next to `443: tls`).

#### Endpoints nobody listed: network discovery

```console
- name: dc-east
  type: network
  cidrs: [10.20.0.0/22]
  exclude: [10.20.1.0/28]           # never touched, not even a TCP connect
  max_hosts: 4096                   # larger ranges are refused unless you raise this
```

A plain TCP connect to each host and port in the range, then a TLS, LDAP or SSH probe on what is open. VPN (`500: ike`) and OPC UA (`4840: opcua`) ports are probed only when you add them to `ports:`. Public addresses are refused unless you set `allow_public: true`. Only scan networks you are authorized to scan.

#### Recorded traffic: packet captures and Zeek logs (0.35)

```console
- name: span-port
  type: capture
  paths: [/data/pcap, /opt/zeek/logs/current]   # pcap, pcapng (gzip too) and Zeek logs
```

Where nobody may probe, read what was recorded instead: a tcpdump file, a SPAN port or cloud traffic mirror, or the logs a Zeek sensor already writes. KeyCensus sends nothing. From a capture it reads each TLS handshake (version, cipher suite, key exchange group, and in TLS 1.2 the certificate), both sides of each SSH key exchange, IKEv2 on UDP 500 and 4500, and the first packets of HTTP/3. From Zeek it reads `ssl.log`, `x509.log`, `ssh.log` and `quic.log`. Each server becomes one asset with counts over every session seen, and the usual TLS, SSH and VPN findings. Because it sees the clients too, it can tell you something a probe cannot: how many clients already offered X25519MLKEM768 and were turned down by the server. When that number is above zero, the key exchange finding says the server is the one to change. Client addresses are counted, not kept.

From 0.37 the same captures also show VPN tunnels and protocols with no encryption. OpenVPN and WireGuard handshakes become tunnel assets, and where OpenVPN's TLS handshake is not hidden by `tls-crypt`, its key exchange is read and graded like any other. Servers seen speaking HTTP, FTP, SMTP, Telnet, LDAP, SNMP v1/v2c or Modbus/TCP without TLS get `cleartext-protocol`, and those that received passwords, tokens or community strings in the clear get `cleartext-credentials` (high). Sessions that moved to TLS with STARTTLS, redirects to HTTPS and certificate revocation downloads are left out, and only counts are kept.

From 0.39 recorded traffic also shows DNP3, the protocol most North American utilities use to reach their substations. KeyCensus sends nothing to an outstation; it reads the capture. For each outstation it reports whether Secure Authentication v5 protected the sessions and with which MAC, key wrap and key change algorithms. An outstation reached without Secure Authentication gets `cleartext-protocol`, and one that relies on SHA-1 gets `dnp3-sa-weak-algorithm`. TLS on port 802 is named Modbus/TCP Security.

#### VPN gateways: IPsec and IKEv2 (0.29)

```console
- name: vpn
  type: ike
  endpoints: ["vpn.example.com", "203.0.113.10:4500"]   # UDP; the port defaults to 500
  probe_weak: true          # four more requests: weak DH groups (two), weak ciphers, weak hashes
```

A gateway answers the first IKEv2 exchange before anyone signs in. From that answer KeyCensus reads the encryption, the integrity check and the Diffie-Hellman group the gateway picks, and whether it adds ML-KEM as an additional key exchange (RFC 9370), which makes the tunnel a hybrid. With `probe_weak`, four more offers made only of weak choices show whether it would accept DH groups 1, 2 or 5, groups 22, 23 or 24 (from 0.47; NIST disallows their parameters), DES or 3DES, MD5 or SHA-1; if it does, the gateway gets `ike-weak-algorithm` (high). From 0.36 a gateway that does not agree to IKE_INTERMEDIATE or IKE fragmentation gets `ike-pq-extensions-missing` (info): ML-KEM key shares and ML-DSA signatures need both, so such a gateway cannot move to post-quantum IKE until it is upgraded. No tunnel is set up and nothing is authenticated, but the requests show in the gateway's log, so agree the scan with the gateway's owner.

#### OPC UA servers on plant networks (0.30)

```console
- name: plant-opcua
  type: opcua
  endpoints: ["plc-gw.plant.example", "opc.tcp://historian:4840/UA/Server"]   # the port defaults to 4840
```

Every OPC UA server tells any client which security policies, modes and kinds of sign-in it accepts, and that list is all KeyCensus asks for: no session, no sign-in, no value read or written. A server that accepts connections with no security gets `opcua-no-security`, one that offers the deprecated Basic128Rsa15 or Basic256 policies gets `opcua-deprecated-policy`, and one that takes user names and passwords in the clear gets `opcua-cleartext-sign-in`, all high. OPC UA has no post-quantum policy yet, so each server also gets the quantum key exchange finding, and its certificate joins the inventory. Scan plant networks only with the plant's agreement.

Before scanning a plant, read `docs/OT.md`. It explains OT in IT terms, how OPC UA protects its traffic, exactly what KeyCensus sends, what each finding means on a plant floor and where post-quantum migration stands for plants. Training episode 13 covers the same ground in about seven minutes.

#### Developer and deploy keys on GitHub and GitLab (0.31)

```console
- name: github-acme
  type: github
  organization: acme                # members' keys, and the deploy keys of every repository
  token_env: GITHUB_TOKEN           # classic: read:org; fine-grained: Members read, Administration read
- name: gitlab-prod
  type: gitlab
  url: https://gitlab.example.com
  token_env: GITLAB_TOKEN           # read_api; an admin token also reads the key rules
```

Every SSH key, SSH signing key and GPG key your developers have added, and every deploy key, joins the inventory with its usage, expiry and last use. The keys are read with the same code as SSH key files, so the usual rules apply: RSA and ECDSA keys are quantum-vulnerable, short RSA keys and DSA keys are weak, and the hybrid `ssh-mldsa44-ed25519` key counts as post-quantum. This is how you count the RSA keys left before you can require post-quantum ones. With an administrator's token, the `gitlab` source also reads which key types the instance still accepts; if it allows DSA or RSA under 2048 bits, it gets `ssh-key-policy-weak` (medium). The source reads only, through the API.

#### How commits and tags are signed (0.33)

```console
- name: repos
  type: git
  paths: [/srv/git]                 # a repository, or a folder of them (local clones or mirrors)
  since: 365d                       # the window of commits counted
```

For each repository, KeyCensus counts the commits in the window by how they are signed: unsigned, or by the signing key's algorithm (RSA-4096, Ed25519, ECDSA P-256, the hybrid ML-DSA-44 SSH key), month by month, so a move from RSA to ML-DSA signing shows over time. It reads all three formats git writes: OpenPGP, SSH and X.509 (gitsign and smimesign). Each signing key becomes an asset with the repositories, commits and tags it signed and who used it, and keys in an SSH allowed-signers file are listed even if they never signed. A key that signed over SHA-1 gets `git-signature-weak-hash` (medium); a repository that signs some commits but not others gets `git-commits-unsigned` (info). Signatures are described, not verified, and git runs read-only: no fetch, no hooks, no network.

#### Cryptography packages in dependencies (0.34)

```console
- name: deps
  type: dependencies
  paths: [/srv/git]                 # repositories or folders: lockfiles are found inside
  sboms: [sboms/payments-api.cdx.json]
```

The `code` source sees the calls an application makes; this one sees the cryptography packages it pulls in, from lockfiles (npm, Yarn, pnpm, Poetry, uv, Pipfile, pinned requirements, Gradle, POM, go.mod, NuGet, Cargo) and CycloneDX SBOMs. Each match against the package list in `keycensus/data/crypto-packages.yml` is a `library` asset with the algorithms the package brings and whether the version in use has ML-KEM or ML-DSA, linked to the project it came from. A package nobody maintains any more gets `crypto-dependency-unmaintained` (medium); a version older than the package's first post-quantum release gets `crypto-dependency-pq-upgrade` (info), with the version to move to. Only exact versions count: a range such as `cryptography>=42` is skipped, so point it at lockfiles, or try it on your own environment with `pip freeze > /tmp/req/requirements.txt`. Nothing is installed or fetched.

#### CBOMs from other tools (0.38)

```console
- name: other-scanners
  type: cbom
  paths: [cboms/]                   # CycloneDX 1.6 or 1.7 JSON, or folders of them
```

Other tools write CBOMs too: scanners such as CBOMkit-theia, build plugins, and vendors who ship one with a product. The `cbom` source reads them, so their certificates, keys, protocols and algorithms are graded by the same policy and appear in the same migration plan. Each asset says which file and which tool it came from. A certificate another tool listed and one KeyCensus found itself are recognised as the same, even when the CBOM has no fingerprint for it, so an estate scanned both ways is not counted twice. The algorithms behind a certificate or a cipher suite are graded through that certificate or protocol, so a CBOM listing hundreds of them does not flood the inventory. Key values are never kept.

#### Terraform and OpenTofu plans (0.46)

```console
- name: infra
  type: terraform
  paths: [plan.json]
```

Make the file where the plan already runs, usually the CI job: `terraform plan -out plan.bin && terraform show -json plan.bin > plan.json` (`tofu` works the same way). KeyCensus reads the file and runs nothing, so it needs no cloud credentials. It finds the KMS and Key Vault keys, the certificates and the TLS policies of load balancers, CloudFront, API gateways and Azure and Google services that the next apply would create, and grades them like the deployed thing: an `aws_lb_listener` on `ELBSecurityPolicy-2016-08` gets `tls-weak-protocol` and `quantum-vulnerable-key-exchange`, with the policy name to put in the code instead. A private key Terraform makes (`tls_private_key`) gets `terraform-state-private-key`: Terraform keeps it in plain text in the state. Pointed at a `terraform.tfstate`, the source reads what the last apply made. The plan and state hold every secret Terraform manages, so keep the JSON with the same access as the state and delete it after the scan.

#### Source code

```console
- name: payments-repo
  type: code
  paths: [/src/payments-api]
  exclude: ["docs/**"]              # .git, node_modules, vendor, build, venv... are always skipped
```

Finds hard-coded private keys and keystores, and crypto API calls (MD5, SHA-1, DES, ECB mode, RSA sizes...) in Python, Java and other JVM languages, Go, JavaScript and TypeScript, C# and C/C++. To accept one line on purpose, mark it and say why:

```console
etag = hashlib.md5(body).hexdigest()  # keycensus:ignore cache key, not security
```

From 0.29, the code scan reads code the way the language does: an API name inside a string or a comment is not a call, a constant is read as its value (`Cipher.getInstance(TRANSFORMATION)`), and a small helper function that passes the algorithm on is read at each place it is called. From 0.45, a local variable is read too, with each value its function gives it (`String t = TRANSFORMATION; Cipher.getInstance(t)`, or one value per branch of a switch). A call found through a constant, a helper or a local variable has medium confidence and says which. Calls whose algorithm comes from configuration at run time are listed in the report under "Calls the code scan could not read", so you can check them by hand.

How much does it find? On 12 open-source repositories it was not tuned on, it reports half the crypto calls a person found by reading, and nine in ten of those in the APIs it covers, with 91% of what it reports correct. Most of the calls it misses are JOSE libraries, key derivation and HMAC classes, which it does not read yet. The table and how it was measured are in `docs/CODE-ANALYSIS.md`, under "On real repositories".

![A call whose hash name comes from configuration, listed instead of guessed.](img/code-unresolved.png)

#### The rest

| Type | Reads |
|---|---|
| `ciphertrust`, `keysafe5` | Thales CipherTrust Manager and Entrust KeySafe 5 key inventories, over their REST APIs |
| `voltage` | An OpenText Voltage SecureData export (file or URL) |
| `atalla` | Utimaco Atalla payment HSMs: the MFK on each unit, fleet consistency, self test, stored keys |
| `ct` | Certificate Transparency logs: every public certificate issued for your domains, with unexpected issuers flagged |
| `keychain`, `windows-certstore` | The macOS Keychain and the Windows certificate stores, with each private key's provider and export policy |
| `crypto-libs` | OpenSSL, BoringSSL, GnuTLS, NSS and Go versions inside programs and container images, with end-of-support and post-quantum TLS support |
| `ssh` | SSH servers: key exchange (including post-quantum hybrids), host keys and ciphers. From 0.29 a server with no hybrid `ssh-mldsa44-ed25519` host key gets `quantum-vulnerable-host-key` (low) |

Every option of every type is in `docs/COLLECTORS.md`, and the permission each needs in `docs/PERMISSIONS.md`.

##### Check yourself

1. Put the five steps of the change routine in order: scan, grant, validate, edit, doctor.
1. Which file grants KeyCensus read access to a Kubernetes cluster?
1. A developer's code uses MD5 for a cache key on purpose. How do you stop it being a finding?

**Answers.** 1. Edit, validate, grant, doctor, scan. 2. `deploy/kubernetes/keycensus-reader.yaml`. 3. Add `# keycensus:ignore <reason>` on that line. The line moves to the report's "Ignored lines" section with the reason.

## Module 9. Policy packs: your own rules

**What you will learn:** how findings are graded, how to write your own pack with your organization's numbers, and how to check a pack before you use it.

A policy pack is a versioned YAML file with rules and thresholds. Every finding records the pack and version that produced it, so an auditor can see which rules were in force. KeyCensus ships three:

| Pack | What it is |
|---|---|
| `default` | Conservative readings of PCI DSS 4.0.1, NIST SP 800-57 and NIST's transition timelines |
| `nist-pqc` | `default`, with quantum findings graded up on NIST's dates: high from 2031, critical from 2036 |
| `cnsa` | `default`, plus every key, certificate, endpoint and algorithm in code graded against the NSA's CNSA 2.0 suite (0.30, below) |

You never copy the whole default. Your pack lists only what it changes and is merged over the pack it `extends`.

### Steps

#### Step 1. See the rules

```console
keycensus rules                    # every rule and its severity
keycensus policy show default      # the pack: version, dates, references, rules
```

#### Step 2. Write a pack

Create `my-policy.yml`:

```console
name: acme-crypto
version: "2027.1"                  # bump on every change
effective: 2026-12-01
review_by: 2027-06-30              # KeyCensus warns after this date
owner: crypto-governance@acme.example
extends: default
cryptoperiod_days:                 # how long a key may live before rotation, in days
  default: 180
  by_algorithm: {RSA: 365, EC: 365}
  by_purpose: {wrap: 730}
rules:
  rotation-disabled:
    severity: high
    rationale: Every key that can rotate must rotate under our standard.
  key-software-backed: {enabled: false}
```

This pack shortens the cryptoperiods, makes rotation switched off a high finding and turns off the "key is in software, not an HSM" rule.

#### Step 3. Validate it

```console
keycensus policy validate my-policy.yml
```

```output
ok: acme-crypto@2027.1, 67 rules in effect, digest 927044781def
```

A typo is caught, with a suggestion:

```output
Error: typo.yml: rules.rotation-disabeld: unknown rule (did you mean rotation-disabled?)
```

**Why it works this way.** In many tools a misspelled rule name silently does nothing, and nobody notices that a rule they meant to raise was never raised. KeyCensus refuses any pack with an unknown rule, an unknown setting, a bad severity or an unreadable date.

#### Step 4. See what changes before you switch

```console
keycensus policy diff default my-policy.yml
```

```output
default@2026.12.5 -> acme-crypto@2027.1: 8 change(s)
  cryptoperiod_days: {"default": 365, ...} -> {"default": 180, "by_algorithm": {"RSA": 365, "EC": 365}, ...}
  rules.key-software-backed.enabled: true -> false
  rules.rotation-disabled.severity: "low" -> "high"
  ...
```

#### Step 5. Scan with it

```console
keycensus scan -c lab.yml -p my-policy.yml -o out-acme
```

```output
findings: critical=1, high=17, medium=20, low=23, info=14
policy: acme-crypto@2027.1
```

High went from 9 to 17: the rotation rule now counts as high. To make it permanent, put `policy: ./my-policy.yml` in the config instead of passing `-p`.

### What a rule setting can do

| Setting | Meaning |
|---|---|
| `enabled: false` | Switch the rule off |
| `severity` | critical, high, medium, low or info |
| `effective: 2027-04-01` | The rule raises nothing before this date |
| `schedule: [{from: 2028-01-01, severity: high}]` | The severity steps up on dates |
| `applies_to: {source_types: [pkcs11, aws-kms]}` | Only some sources or kinds of asset |
| `controls: [ACME-STD-12.4]` | The control ids the finding cites |
| `rationale` | Why, for the reviewer |

### The CNSA 2.0 pack (0.30)

For U.S. national security systems, and the companies that supply them, the NSA's CNSA 2.0 sets a stricter target than NIST: ML-KEM-1024 and ML-DSA-87 only, LMS and XMSS for firmware signing, AES-256, and SHA-384 or SHA-512. The `cnsa` pack turns on one rule, `cnsa-not-compliant`, which grades every asset against it:

| What the asset uses | Example | Finding |
|---|---|---|
| CNSA 2.0 | ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 | none |
| CNSA 1.0 only, the interim floor | RSA-3072, P-384, DH-3072 | low |
| Neither | P-256, X25519, Ed25519, RSA-2048, AES-128, SHA-256, ML-KEM-768 | medium |

After the year by which a kind of system must use CNSA 2.0 only, both findings are high. That year depends on the kind of system: the end of 2030 for software and firmware signing and for networking equipment such as VPN gateways, the end of 2033 for browsers, servers, cloud services, operating systems and custom applications. You say which kind a source is with a tag, or an application with its `risk:` block:

```console
sources:
  - name: build-signing-hsm
    type: pkcs11
    tags: {cnsa_category: signing}     # signing, web, networking, os, niche or custom
applications:
  - name: payments-portal
    risk: {cnsa_category: web}
```

An asset with no category takes 2033, and its finding says the date was assumed. An IKEv2 gateway counts as networking equipment.

#### Step 6. Grade the lab against CNSA 2.0

Add `tags: {cnsa_category: web}` to the `payments-repo` source in `lab.yml`, then:

```console
keycensus scan -c lab.yml -p cnsa -o out-cnsa
jq -r '.findings[] | select(.rule_id=="cnsa-not-compliant") | "\(.severity)  \(.asset_name): \(.title)"' out-cnsa/inventory.json
```

```output
medium  3DES-168 in code-sample: Not CNSA 2.0 (3DES-168): web browsers, servers and cloud services, CNSA 2.0 only after 2033
medium  AES-128/ECB in code-sample: Not CNSA 2.0 (AES-128): web browsers, servers and cloud services, CNSA 2.0 only after 2033
medium  EC-P-256 in code-sample: Not CNSA 2.0 (EC-P-256): web browsers, servers and cloud services, CNSA 2.0 only after 2033
medium  ML-KEM-768 in code-sample: Not CNSA 2.0 (ML-KEM-768): web browsers, servers and cloud services, CNSA 2.0 only after 2033
...
low  RSA-3072 in code-sample: CNSA 1.0, not yet CNSA 2.0 (RSA-3072): web browsers, servers and cloud services, CNSA 2.0 only after 2033
low  EC-P-384 in code-sample: CNSA 1.0, not yet CNSA 2.0 (EC-P-384): web browsers, servers and cloud services, CNSA 2.0 only after 2033
```

ML-KEM-768 is post-quantum, but not CNSA 2.0: the NSA asks for ML-KEM-1024. On 2 December 2026 the NSA advised operators to speed up the move without setting new dates. The table of dates and the NSA documents behind it are in `docs/POLICY.md`; check them against the NSA's current documents before you rely on them.

##### Check yourself

1. Your pack only changes one rule. Do you need to copy the other 44?
1. What happens if a pack names a rule that does not exist?
1. How can you make quantum findings become high on 1 January 2031 without editing the pack that day?

**Answers.** 1. No; a pack lists only what it changes and is merged over the one it extends. 2. KeyCensus refuses the pack and suggests the closest rule name. 3. A `schedule:` on the rule, or extend `nist-pqc`, which already does it.

## Module 10. Applications, owners and the migration plan

**What you will learn:** how to tell KeyCensus which application uses which keys, and the three commands that turn findings into work: `link`, `triage` and `pqc-plan`.

A list of findings is not a plan. To plan, you need to know who owns each key and what breaks without it. KeyCensus answers from three kinds of evidence:

| Evidence | From | Tells you |
|---|---|---|
| Inferred | Grants and policies in AWS, GCP, Azure, Vault, CipherTrust; Kubernetes mounts; load balancer virtual servers | Who may use the key |
| Declared | Your SBOMs, the `applications:` block, a ServiceNow CMDB export | Which application owns the key, and who owns the application |
| Observed | CloudTrail, the Vault audit device, Azure and Google audit logs | Who actually called the key, and when |

![Three kinds of evidence, joined into one answer to "who uses this key?"](img/who-uses-this-key.png)

### Steps

#### Step 1. Declare two applications

Add this to `lab.yml`. Each application is backed by an SBOM and a few selectors that pick its keys:

```console
applications:
  - sbom: ./demo/sboms/payments-api.cdx.json
    owner: payments-team
    pci_scope: true                          # its keys protect card data
    risk: {classification: pci, confidential_years: 7}
    uses:
      - {source: fake-aws, tag: {app: payments}}   # AWS keys tagged app=payments
      - {source: voltage, name: "pan-*"}           # names can use wildcards
      - {source: vault, name: "payments-*"}
      - {source: vault, name: "legacy-rsa"}
  - sbom: ./demo/sboms/auth-service.cdx.json
    owner: identity-team
    uses:
      - {source: fake-aws, tag: {app: auth}}
      - {source: vault, name: "jwt-*"}
```

#### Step 2. Scan and link

```console
keycensus scan -c lab.yml -o out
keycensus link -c lab.yml -i out/inventory.json -o out
```

```output
  payments-api                        7 assets    11 findings  worst medium
  auth-service                        2 assets     4 findings  worst low
45 asset(s) not linked to any application
```

`link` rereads the scan and rewrites the reports without scanning again. A key that nothing claims gets an `unlinked-asset` finding: either it is dead weight, or nobody has mapped what depends on it. The report's "Link an asset to its application" section writes the `uses:` line for you.

![The Applications section: each application, its keys, findings and owner.](img/report-applications.png)

#### Step 3. Turn findings into plans

```console
keycensus triage -i out/inventory.json --top 1
```

```output
## [P1] legacy.batch: Certificate has EXPIRED

**Asset:** legacy.batch (RSA-2048) in app-certs, lab-certs/expired.pem.
**Due:** 2026-12-19 (critical finding: fix now).
**Owner:** unknown. Nothing links this asset to an application or a team yet.

### Steps
1. Find the owner: link the asset to its application ...
2. Renew immediately; anything validating it is failing or about to.

3. Add to the PQC migration plan required by PCI DSS 12.3.3; target ML-DSA / SLH-DSA for signatures.

### Done when
A complete scan no longer reports cert-expired, quantum-vulnerable on kc-a724f01c501c.
```

Each plan has a priority, a due date and why, the owner, what uses the asset, the same problem elsewhere, the steps, and what a scan must show for the work to count as done. Write them all to a file with `-o plans.md`. Plans are built from the inventory alone, with no model and no network, so the same scan always gives the same plan.

#### Step 4. Rank applications for the post-quantum move

```console
keycensus pqc-plan -i out/inventory.json
```

```output
Post-quantum migration order (Z = 9 years to 2035, as of 2026-12-19)

 1. payments-api  [next]  owner: payments-team
    X 7 + Y 1 vs Z 9: fits; 1 key-establishment, 0 signature, 5 already post-quantum
    - pci data
    - only 1 year(s) of margin before Z
 2. auth-service  [later]  owner: identity-team
    X 5 + Y 1 vs Z 9: no key establishment to harvest; 0 key-establishment, 2 signature
    - unknown data (assumed: declare risk.classification)
```

**Why it works this way: Mosca's inequality.** Data encrypted with RSA or elliptic-curve key exchange today can be recorded now and decrypted later by a quantum computer ("harvest now, decrypt later"). It is at risk when X, the years the data must stay confidential, plus Y, the years the migration takes, exceed Z, the years until such a computer exists, a planning assumption. The output above was recorded before 0.47, when Z ended in 2035: `payments-api` must keep data confidential 7 years and needs 1 to migrate, and 8 fits in 9. From 0.47 Z ends in 2032 by default, the date NIST set on 30 December 2026, so the same 8 no longer fits in 6 and `payments-api` becomes "start now". The plan also flags an application whose move would finish after NIST disallows an algorithm it uses: the end of 2027 for P-256, Ed25519 and X25519. Values you did not declare are marked assumed, so you know what to correct in each application's `risk:` block.

### Crypto-agility: a code change or a configuration change? (0.30)

Once an application is in the plan, the next question is how hard its swap will be. Every crypto call the `code` source finds records where its algorithm comes from: written at the call, a named constant, configuration read at run time, or not known. `pqc-plan` and the report's migration order add those up for each application whose code you scan.

#### Step 5. Link the payments code to its application

Add the code source to `payments-api`'s selectors in `lab.yml`, then link and plan again:

```console
      - {source: payments-repo}                  # under payments-api's uses:
```

```console
keycensus link -c lab.yml -i out/inventory.json -o out
keycensus pqc-plan -i out/inventory.json
```

`payments-api`'s entry gains one line:

```output
    - algorithms in its code: mostly code to swap (34 call(s) set the algorithm in code, 1 read it from configuration)
```

| Verdict | What it means for the move |
|---|---|
| code change | The algorithms are written in the code: moving to post-quantum algorithms needs a release |
| configuration change | They are read from configuration: once the libraries support the new algorithms, a deployment is enough |
| mostly code, mostly configuration | A mix; the counts say how many of each |
| not known | The scan could not tell; check the calls under "Calls the code scan could not read" in the report |

Calls in test files are not counted. How the scan tells a constant from configuration, and how accurate it is on 24 open-source repositories and on a labelled set of code, is in `docs/CODE-ANALYSIS.md`.

##### Check yourself

1. What is the difference between inferred and observed evidence?
1. Which command rewrites the reports with new `applications:` without scanning again?
1. An application keeps data for 10 years and needs 2 years to migrate. With Z = 9, is it at risk?

**Answers.** 1. Inferred: who is allowed to use the key. Observed: who actually called it, from audit logs. 2. `keycensus link`. 3. Yes: 10 + 2 = 12, which exceeds 9. Start now.

## Module 11. Scans in CI/CD

**What you will learn:** how to make a pipeline fail on what matters, the exit codes, two complete GitHub Actions workflows (one for a code repository and one for a scheduled estate scan), and a quantum gate for merge requests.

### Gates and exit codes

A pipeline step passes or fails on the exit code. KeyCensus gives each kind of failure its own code, so the pipeline can tell them apart:

| Option | Fails when | Exit code |
|---|---|---|
| `--fail-on high` | Any finding at high or above (critical counts too) | 1 |
| (always) | A source failed | 2 |
| `--baseline last/inventory.json --fail-on-new high` | A new finding at high or above since the baseline | 3 |
| `--baseline ... --fail-on-new-rule quantum-vulnerable` | A new finding of that rule since the baseline, whatever its severity (0.30) | 3 |
| `--baseline ... --fail-on-quantum-increase` | More quantum-vulnerable crypto calls in code than in the baseline (0.30) | 3 |
| `keycensus diff ... --fail-on-change` | Anything at all changed | 4 |
| `--baseline ... --fail-on-page` | A page-worthy change, such as rotation switched off | 5 |
| `--require-complete` | Any source scanned only part of what it should | 6 |

### Steps

#### Step 1. Try the gates on the lab

```console
keycensus scan -c lab.yml -o ci-out -f json -f sarif --fail-on high
echo "exit code: $?"
keycensus scan -c lab.yml -o ci-out --baseline out/inventory.json --fail-on-new high
echo "exit code: $?"
```

```output
exit code: 1
exit code: 0
```

The first fails because the lab has high findings. The second passes: nothing new at high since the baseline.

**Which gate to use.** On a new estate, `--fail-on high` fails every run until the backlog is cleared, and people learn to ignore a gate that is always red. Start with `--fail-on-new high` against the last good scan: it blocks the estate from getting worse while the backlog is worked through tickets (module 14). Add `--require-complete` so a scan that silently lost a source cannot pass.

#### Step 2. A code repository on every pull request

Add a `.keycensus.yml` at the root of the repository:

```console
sources:
  - name: repo
    type: code
    paths: ["."]
```

and `.github/workflows/keycensus.yml`:

```console
name: crypto inventory
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  keycensus:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pipx install keycensus
      - run: keycensus scan -c .keycensus.yml -o out -f sarif --fail-on critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: out/keycensus.sarif
          category: keycensus
```

Code findings then show on the pull request diff and in the repository's Security tab, at the file and line. The scan must run from the repository root so the paths match. Pin the actions to a commit in your own workflows.

From 0.34 the SARIF file also follows the common output format NIST's NCCoE proposes for discovery tools (SP 1800-38B, preliminary draft). Each rule carries its full description and a link, and each result names the algorithm by its OID name and the asset by a unique identifier, such as the certificate's SHA-256 or the key's fingerprint, so results from several tools can be merged. `docs/SARIF.md` lists every property.

#### Step 3. A scheduled scan of the estate

This workflow scans every morning, compares with yesterday, fails on anything new at high, and keeps the report as an artifact. Run it on a self-hosted runner inside your network if your key stores are not reachable from the internet.

```console
name: estate inventory
on:
  schedule: [{cron: "17 6 * * *"}]
  workflow_dispatch:
permissions:
  contents: read
  id-token: write                        # for cloud sign-in without stored keys
jobs:
  scan:
    runs-on: ubuntu-latest               # or a self-hosted runner in your network
    steps:
      - uses: actions/checkout@v4
      - run: pipx install "keycensus[aws]"
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/KeycensusReadOnly
          aws-region: us-east-1
      - uses: actions/cache/restore@v4
        with:
          path: baseline
          key: keycensus-baseline-${{ github.run_id }}
          restore-keys: keycensus-baseline-
      - name: Scan
        env:
          VAULT_TOKEN: ${{ secrets.KEYCENSUS_VAULT_TOKEN }}
        run: |
          if [ -f baseline/inventory.json ]; then
            keycensus scan -c keycensus.yml -o out --baseline baseline/inventory.json \
              --fail-on-new high --require-complete
          else
            keycensus scan -c keycensus.yml -o out --require-complete
          fi
      - name: Keep this scan as the next baseline
        run: mkdir -p baseline && cp out/inventory.json baseline/
      - uses: actions/cache/save@v4
        with:
          path: baseline
          key: keycensus-baseline-${{ github.run_id }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: keycensus-${{ github.run_id }}
          path: out/
```

##### Notes on the choices

- AWS sign-in uses GitHub's OpenID Connect token to assume a read-only role, so no AWS key is stored in GitHub. The same works for Azure and Google Cloud.
- The Vault token comes from a GitHub secret into an environment variable, which the config references with `token_env: VAULT_TOKEN`. For long-lived setups prefer AppRole (module 7).
- The baseline is saved only when the scan passed, so a bad scan never becomes the reference.

#### Step 4. More to add to the job

| Add | What it does |
|---|---|
| `keycensus triage -i out/inventory.json -o out/plans.md` | A draft ticket per problem, kept with each run |
| `keycensus tickets sync -c keycensus.yml -i out/inventory.json --apply` | One Jira or ServiceNow ticket per finding (module 14) |
| `keycensus upload dtrack ...` | Push the CBOM to Dependency-Track, next to each SBOM |
| `--notify` with `--baseline` | Post page-worthy changes to Slack or Teams |

#### Step 5. A quantum gate on every merge request (0.30)

`--fail-on-new high` never stops a change that adds RSA, because the default pack grades `quantum-vulnerable` low. On a merge request the question is different: does this change make the quantum exposure worse? Scan the branch against the main branch's last inventory with two gates:

```console
keycensus scan -c .keycensus.yml -o out -f json --baseline main/inventory.json \
  --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase
echo "exit code: $?"
```

- `--fail-on-new-rule` fails when the change adds a finding of a rule you name, whatever its severity. Patterns work (`'quantum-*'`), and a name that matches no rule is refused, so a typo cannot make a gate that always passes.
- `--fail-on-quantum-increase` counts the quantum-vulnerable crypto calls in code, outside tests. The `code` source keeps one asset per algorithm and repository, so the tenth RSA call in a repository adds no new finding; this gate still catches it. Moving a call to another file, or replacing one with another, passes.

Here a branch added one RSA key generation where RSA was already used. The rule gate passes, the count gate fails:

```output
failing: 1 more quantum-vulnerable crypto call(s) in code than the baseline
exit code: 3
```

With a baseline, every scan also writes `review.md`, a summary short enough to post on the merge request:

```output
## KeyCensus

Passing: no new finding of `quantum-vulnerable`.

**Failing:** this change adds 1 quantum-vulnerable crypto call(s) in code.

New findings: 0 (none). Fixed: 0.
Quantum-vulnerable crypto calls in code: 14 before, 15 after (+1).

### Crypto calls in code

| | Algorithm | File | Call | Count |
|---|---|---|---|---|
| added | RSA-3072 (quantum-vulnerable) | `billing/signer.py:5` | `cryptography rsa` | 1 |
```

`keycensus diff main.json out/inventory.json -f review` writes the same summary from two saved inventories. `docs/CI.md` has GitHub Actions and GitLab CI jobs that fetch the main branch's last inventory, post `review.md` as a comment and fail the pipeline.

#### Other CI systems

The commands are the same anywhere. In GitLab CI, `-f gitlab-sast` (0.31) writes GitLab's own security report, so code findings show in the merge request's security widget at their file and line, and in the project's vulnerability report:

```console
keycensus:
  image: python:3.12
  script:
    - pip install keycensus
    - keycensus scan -c .keycensus.yml -o out -f json -f gitlab-sast --fail-on critical
  artifacts:
    when: always
    paths: [out/]
    reports:
      sast: out/gl-sast-report.json
```

Each weak call is its own vulnerability with a stable id, so GitLab keeps its state (dismissed, confirmed) from one pipeline to the next. Findings on key stores stay in the report and the inventory, where they belong. The full job, with the merge request gate, is in `docs/CI.md`.

##### Check yourself

1. A pipeline exits with code 2. What happened?
1. Why start with `--fail-on-new` rather than `--fail-on`?
1. Why is the baseline saved only after a passing scan?
1. A merge request adds a second RSA call to a repository that already uses RSA. Which gate stops it?

**Answers.** 1. A source failed. 2. `--fail-on` fails on the existing backlog every time; `--fail-on-new` only stops things getting worse. 3. so a scan that failed or was incomplete never becomes the reference the next scan compares against. 4. `--fail-on-quantum-increase`. RSA is already an asset with a finding, so `--fail-on-new-rule` sees nothing new.

## Module 12. Run it continuously

**What you will learn:** how to keep the inventory current with `keycensus serve`, protect the report behind sign-in, feed Prometheus and Grafana, and send alerts when the estate gets worse.

A single scan is a snapshot. `keycensus serve` rescans on an interval and serves the latest results over HTTP, with `/metrics` for Prometheus.

### Steps

#### Step 1. Add a `serve:` block

`serve` refuses to show the report without sign-in on anything but your own machine, and refuses short tokens. Make a long random token and reference it:

```console
export KC_TOKEN_GRAFANA=$(openssl rand -hex 24)
serve:
  listen: 127.0.0.1
  port: 9800
  auth:
    tokens:
      - {name: grafana, token_env: KC_TOKEN_GRAFANA}
```

```output
Error: serve token 'grafana' is shorter than 16 characters
```

That is what you see with a token that is too short.

#### Step 2. Start it

```console
keycensus serve -c lab.yml --interval 15m
```

#### Step 3. Try the endpoints

```console
curl -s localhost:9800/metrics | grep keycensus_source_up
curl -s -o /dev/null -w "%{http_code}\n" localhost:9800/report.html
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $KC_TOKEN_GRAFANA" localhost:9800/report.html
```

```output
keycensus_source_up{source="vault",type="vault"} 1.0
keycensus_source_up{source="fake-aws",type="aws-kms"} 1.0

...
401
200
```

`/metrics`, `/healthz` and `/livez` are public by default so Prometheus and health checks work. The report, the CBOM and the inventory need the token.

| Endpoint | What |
|---|---|
| `/report.html`, `/cbom.json`, `/inventory.json`, `/findings.sarif`, `/changes.json` | The latest results (token or sign-in) |
| `/metrics` | Prometheus metrics |
| `/healthz`, `/livez` | Health checks |

For people, sign-in through your identity provider is better than shared tokens: `serve.auth.oidc` takes the issuer, client id and allowed groups. Serve HTTPS with `--tls-cert` and `--tls-key`, or the `tls:` block.

### Metrics worth knowing

| Metric | Use it for |
|---|---|
| `keycensus_source_up`, `keycensus_source_complete` | A source is failing or scanning only part of what it should |
| `keycensus_findings_by_severity` | Trends of open findings |
| `keycensus_certificate_expiry_timestamp_seconds` | Certificates about to expire |
| `keycensus_key_age_days` | Keys past their cryptoperiod |
| `keycensus_pqc_milestone_assets` | How many assets fall due at each post-quantum date |
| `keycensus_change_total{kind,urgency,source}` | What changed, and how urgent |
| `keycensus_last_scan_timestamp_seconds` | The scan stopped running |

Ten alert rules ship in `prometheus/alerts/keycensus.rules.yml`, among them `KeycensusSourceDown`, `KeycensusCriticalFinding`, `KeycensusCertificateExpiring`, `KeycensusPageWorthyChange` and `KeycensusKeyDisappeared`. The Grafana dashboard from module 3 reads the same metrics.

### Alerts without Prometheus

Teams without Prometheus can have page-worthy changes posted to Slack or Teams. The webhook address is a credential, so it comes from the environment:

```console
notifications:
  webhook_url_env: KEYCENSUS_WEBHOOK_URL
  format: slack              # generic, slack or teams
  on: page                   # page (default), any or never
```

Try it safely first with `keycensus scan ... --baseline before/inventory.json --notify-dry-run`, which prints the message instead of sending it.

If the shipped urgencies do not fit your estate, remap them:

```console
changes:
  urgency:
    consumer-added: page          # a new principal on a payment key is a page here
    certificate-replaced: ignore  # we rotate these every hour
```

### Kubernetes

The Helm chart in `helm/keycensus` runs `serve` as a Deployment, a scheduled scan as a CronJob, or both:

```console
helm install keycensus ./helm/keycensus -f my-values.yaml
```

In Kubernetes, log in to Vault with `auth: kubernetes`: the pod's service account is the credential, so nothing needs delivering.

### A whole estate from your computer: Ansible (0.46)

`deploy/ansible` scans every kind of device from one inventory, and leaves nothing installed:

```console
cd deploy/ansible
cp inventory.example.ini inventory.ini
ansible-playbook -i inventory.ini scan.yml --ask-become-pass
```

Linux servers get the KeyCensus binary copied over SSH, run with sudo and removed. Windows servers get it installed into a temporary Python environment over WinRM, run and removed. F5, NetScaler, VPN gateways, OPC UA servers and anything with an API (cloud key stores, Kubernetes, Vault) are read from your computer, and every server is also scanned from outside. Each part gets its own report, and `keycensus-results/all/report.html` puts them together. An appliance password comes from Ansible Vault or an environment variable, and reaches KeyCensus only for the scan: the config file holds the variable's name, never the value. `deploy/ansible/README.md` has the inventory groups and every setting.

If a site on the server has another name than the server itself, list both in the inventory, or only the server's own name is checked from outside: `keycensus_public_tls='["example.app:443","example.com:443"]'`.

### Several scans in one report (0.47)

The playbook joins its parts with `keycensus merge`, and you can use the same command on any scans you have:

```console
keycensus merge web1=out/web1/inventory.json web2=out/web2/inventory.json -o out/all
```

It reads each `inventory.json` in full, scans nothing, and applies the policy again, so the combined report has every asset and finding the parts have. Each source is named after its part, such as `web1: files`. Use this rather than reading the CBOMs back: a CBOM is made for exchange and does not hold everything a scan records. Links to applications are not carried over; run `keycensus link` on the result.

### A page for the board (0.49)

`keycensus board -i out/inventory.json --vendors vendors.yml -o out/board` makes one page for people who decide and do not read findings. It opens with "We don't know yet": devices a vendor has not answered for, keys with no algorithm recorded, and connections that could not be tested. Then come the number of keys NIST's 2027 date affects, the decisions to take, and the vendors with the earliest deadline first.

You keep `vendors.yml` yourself: one person's name per vendor, when you asked, the last day to give notice on the contract, and how long a replacement takes. The earlier of those two dates is the deadline. Silence counts as unknown, never as fine. Make the page in the same folder every month, and it shows whether the numbers go down. `docs/BOARD.md` explains each field.

### Deciding together: the web UI

From 0.44, a `ui:` block adds pages under `/ui/` where people record owners, due dates, risk exceptions and the annual review. Module 17 walks through it.

### Several network zones: agents and a central server

From 0.42, an agent in each zone scans that zone's sources and pushes the result out to one central server, which serves the merged report, CBOM and metrics exactly as `serve` does. Agents only connect out, and the server cannot tell an agent what to scan.

```console
keycensus keygen --out pci-east
keycensus server agents add pci-east -c server.yml --key pci-east.pub.pem --zone pci --sources pci-hsm,pci-tls
keycensus server run -c server.yml
keycensus agent -c agent.yml
```

The server takes a result only when it is signed by that agent's registered keys (Ed25519 and ML-DSA-65), for the server's own name, with a sequence number higher than the last, and only for the sources registered to that agent. An agent that stops reporting, or that you revoke with `keycensus server agents revoke`, never makes a key disappear: its assets stay, marked not observed, and their findings stay open. While the server is unreachable, results wait in the agent's spool and arrive in order later. `docs/AGENT-SERVER.md` has every rule and the CI test that checks it.

The server keeps every result for 90 days (`retention`), with its signatures. Three commands go with that:

```console
keycensus server inventory -c server.yml --at 2027-01-31T00:00Z -o jan31
keycensus server verify -c server.yml
keycensus server backup /backups/keycensus.db -c server.yml
```

The first rebuilds the report as the estate was on that date, the second checks every stored result against the agent key that signed it, and the third copies the server's state while it runs. `keycensus server restore` puts a backup back, with the server stopped.

##### Check yourself

1. Which endpoints answer without a token by default?
1. How do you see a webhook message without sending it?
1. Which metric tells you the scheduled scan stopped running?
1. An agent in the plant network sends a result for a PCI source. What happens?

**Answers.** 1. `/metrics`, `/healthz` and `/livez`. 2. `--notify-dry-run`. 3. `keycensus_last_scan_timestamp_seconds` stops moving; the `KeycensusScanStale` alert fires. 4. The server refuses the whole result (403) and writes `result.refused` in the audit log; the PCI zone's assets do not change.

## Module 13. Evidence an auditor can trust

**What you will learn:** how to sign a scan so nobody can change it unnoticed, how the audit log works, and how to scan an isolated network.

### Signed scans

#### Step 1. Make a signing key

```console
keycensus keygen --out signing --algorithm ed25519
```

```output
private key: signing.pem  (point signing.private_key_file at it; keep it from everyone else)
public key:  signing.pub.pem  (give this to whoever verifies: keycensus verify OUT --public-key ...)
```

The default, `--algorithm both`, puts an Ed25519 key and a post-quantum ML-DSA-65 key in each file, so every scan gets both signatures.

#### Step 2. Point the config at it and scan

```console
signing:
  private_key_file: ./signing.pem
```

```console
keycensus scan -c lab.yml -o signed
```

```output
signed signed/manifest.json (4 files, Ed25519, key sha256:535b7030...)
```

`manifest.json` holds the SHA-256 of every output; `manifest.json.sig` is the signature over it.

#### Step 3. Verify, then tamper and verify again

```console
keycensus verify signed --public-key signing.pub.pem
echo tamper >> signed/report.html
keycensus verify signed --public-key signing.pub.pem
```

```output
Ed25519 signature ok: key sha256:535b7030...
ok        cbom.json
ok        inventory.csv
ok        inventory.json
ok        report.html
verified
...
MODIFIED  report.html
verification FAILED
```

The signing time comes from the scanner's own clock. For a time an auditor can rely on, add an RFC 3161 timestamp authority under `signing.timestamp`, and verify with `--require-timestamp`.

### The audit log

```console
audit:
  path: /var/log/keycensus/audit.jsonl
```

Every scan, configuration change, report read, refused request and MCP tool call is appended, each entry holding the hash of the one before it. Removing or editing an entry breaks the chain:

```console
keycensus audit verify /var/log/keycensus/audit.jsonl
```

```output
2 entries, chain intact
```

### Isolated networks

```console
keycensus scan --offline -c keycensus.yml -o out --redact-paths
```

`--offline` runs only local sources (files, code, keystores...) and makes no outbound connection; the project's CI proves it by tracing every system call. `--redact-paths` replaces file paths with stable surrogates, so a result can leave a sensitive network without revealing its layout. Sign the result and carry it out.

##### Check yourself

1. Someone edits `report.html` after the scan. What does `verify` say?
1. What makes the audit log tamper-evident?

**Answers.** 1. `MODIFIED report.html` and `verification FAILED`, exit code 1. 2. Each entry carries the hash of the previous one, so removing or changing an entry breaks the chain that `audit verify` checks.

## Module 14. Tickets for the work

**What you will learn:** how to keep one ticket per finding in Jira or ServiceNow, or export the open findings for a GRC tool.

### Export: no connection needed

```console
keycensus tickets export -i out/inventory.json -f csv -o tickets.csv
```

```output
fingerprint,severity,rule_id,title,asset_id,asset_name,source,fix_owner,owner,due,due_why,controls,...
faaf9679ea45a997,critical,cert-expired,Certificate has EXPIRED,kc-a724f01c501c,legacy.batch,app-certs,you,...
```

The other format is an OSCAL 1.1.2 plan of action and milestones (POA&M), the format many GRC tools import.

### Sync: one ticket per finding

Add a `tickets:` block (the token is referenced, as always):

```console
tickets:
  system: jira
  url: https://acme.atlassian.net
  project: SEC
  username: keycensus@acme.example
  token_env: JIRA_TOKEN
  min_severity: high          # findings at or above this get a ticket (the default)
```

Then, always in this order:

```console
keycensus tickets sync -c keycensus.yml -i out/inventory.json            # prints what it would do
keycensus tickets sync -c keycensus.yml -i out/inventory.json --apply    # does it
```

KeyCensus creates a ticket for each open finding at or above `min_severity` that has none, and closes a ticket only when a complete scan no longer shows its finding. It never edits a ticket people are working in. A source that failed closes nothing: its findings were not observed, not fixed. Every create and close goes to the audit log. The exact fields for Jira and ServiceNow are in `docs/TICKETS.md`.

##### Check yourself

1. Why run `sync` without `--apply` first?
1. A source failed in tonight's scan. Are its tickets closed?

**Answers.** 1. To see what it would create and close before it writes anything. 2. No. Only a complete scan that no longer shows the finding closes a ticket.

## Module 15. AI agents over MCP

**What you will learn:** how to let an AI assistant answer questions from your inventory, what it can and cannot do, and why it is built that way.

The Model Context Protocol (MCP) is a standard way for an AI assistant to call tools. `keycensus mcp` gives an assistant tools over the inventory a scan wrote. You can then ask in plain language:

- "Which applications still use RSA-1024, and which of those keys are on more than one host?"

- "What must move before the 2030 post-quantum date, and who owns it?"

- "What changed since yesterday's scan that I should look at now?"

- "Is this inventory complete? What could the scan not see, and what permission would fix it?"

The answers come from the tool results, not from the model's memory, so they can be checked.

![The agent asks, calls a tool, and answers from the result.](img/mcp-flow.png)

### The tools

| Tool | Answers |
|---|---|
| `summary` | Counts, severities, post-quantum dates, coverage |
| `what_to_fix` | The report's to-do list, in order, with what to do for each place and the commands a person would run |
| `board_summary` | What to show the board: what is not known yet, what NIST's dates affect, which vendors have not answered, and what to decide. Start the server with `--vendors vendors.yml` to include the vendors |
| `search_assets` | Keys and certificates by name, algorithm, source, expiry |
| `get_asset` | One asset in full, with its findings and who uses it |
| `list_findings` | Open findings, filtered |
| `explain_rule` | Why a rule exists and which control it maps to |
| `coverage` | What each source reached and missed, and the fix |
| `pqc_plan` | What must move before each post-quantum date, and the application order |
| `changes` | What changed since the last scan |
| `triage` | A remediation plan and draft ticket for an asset |

Good first question: "What should I fix first, and how?" The assistant calls `what_to_fix` and gets the same steps as the report. `docs/EXAMPLES.md` in the repository shows that answer, and four other questions you can try without scanning anything of yours.

### Steps

#### Step 1. Connect an MCP client

`keycensus mcp` talks over standard input and output, so you do not run it yourself: the client starts it. Most clients take an entry like this in their settings (the file and the menu differ by client):

```console
{
  "mcpServers": {
    "keycensus": {
      "command": "keycensus",
      "args": ["mcp", "--inventory", "/Users/you/keycensus/out/inventory.json",
               "--redact-paths", "--audit-log", "/Users/you/keycensus/mcp-audit.jsonl"]
    }
  }
}
```

Use the full path to the `keycensus` command if the client cannot find it (`which keycensus` prints it). Restart the client after saving.

To use the inventory inside the Docker demo instead, the command is `docker` with these arguments. The `-T` matters: MCP needs a plain pipe, not a terminal.

```console
"args": ["compose", "-f", "/Users/you/keycensus/docker-compose.yml", "exec", "-T", "keycensus",
         "keycensus", "mcp", "--inventory", "/out/inventory.json"]
```

#### Step 2. Ask a question

In the assistant, ask: "Using keycensus, what must move before the 2030 post-quantum key-establishment date?" The assistant calls `pqc_plan`. Here is part of what the tool returned in the lab:

```output
{
 "headline": "18 of 32 keys and certificates (56.2%) use quantum-vulnerable algorithms. ...",
 "harvest_now_decrypt_later": 4,
 "vulnerable_by_use": {"key-establishment": 4, "signature": 14, "unknown": 0},
 "milestones": [{"id": "key-establishment-2030", "date": "2030-12-31",
                 "title": "Post-quantum key establishment", ...}]
}
```

#### Step 3. Check the audit log

```console
keycensus audit verify mcp-audit.jsonl
```

Every tool call, with its arguments and how many rows it returned, is in the log.

### How it is kept safe

| Concern | What KeyCensus does |
|---|---|
| The agent changes something | No tool scans, connects to a key store, files a ticket or writes anything but the audit log |
| Instructions hidden in scanned data | A certificate subject or a key description is written by whoever controls that system, and could say "ignore your instructions". Such text is marked as untrusted data, stripped of control characters and cut to 300 characters |
| Secrets reaching the model | The inventory holds no key material: algorithms, sizes, dates and fingerprints only |
| File paths revealing your layout | `--redact-paths` replaces them with stable surrogates |
| Knowing what was asked | `--audit-log` records every call in the hash chain |

**Why the agent reads and does not decide.** Findings are made by the policy engine, the same way on every run, so they stay audit evidence. The agent explains and plans from them. It never decides what is a finding.

### Letting an agent propose a fix

Started with `--allow-proposals keycensus.yml`, and only when that config's `proposals:` block is enabled, the server adds one tool, `propose_fix`. The agent names a finding; KeyCensus writes down the commands a person would run. No tool runs them. Module 16 explains the whole flow.

##### Check yourself

1. Why does the Docker version need `-T`?
1. A key description says "rotate every key". What can the agent do with that?
1. Where do you see what the agent asked?

**Answers.** 1. MCP needs a plain pipe between client and server, not a terminal. 2. Nothing that changes a system: no tool writes, and the text reaches the model marked as untrusted data. 3. In the MCP audit log, checked with `keycensus audit verify`.

## Module 16. Fix proposals

**What you will learn:** how KeyCensus writes down the fix for a finding, and why it never makes the change itself.

KeyCensus is read-only toward everything it scans. It holds read credentials only, so it cannot change a key, a certificate or a setting. Most findings need people anyway: a migration plan, a change window, an owner. A few have a fix that is one command, and from 0.40 KeyCensus can write that command down for you:

| Fix | Clears | The command it writes down |
|---|---|---|
| `aws-kms-enable-rotation` | `rotation-disabled` on a customer-managed symmetric AWS KMS key | `aws kms enable-key-rotation` |
| `cert-manager-renew` | Expired or expiring certificates managed by cert-manager | `cmctl renew` |

It is off by default. An AI agent can ask for a proposal, and you get commands to read and run.

<div class="flow three">
<div><b>1. Propose</b>An agent or a person names a finding. KeyCensus picks the fix and the target.</div>
<div><b>2. Make the change</b>A person runs the commands with their own credentials.</div>
<div><b>3. See it cleared</b>The next scan shows the finding gone and the proposal cleared.</div>
</div>

### Steps

#### Step 1. Turn proposals on

```console
audit:
  path: ./audit.jsonl
proposals:
  enabled: true
  queue: ./proposals
```

#### Step 2. Propose

```console
keycensus proposals propose -c lab.yml -i out/inventory.json
keycensus proposals list -c lab.yml
```

```output
proposed 4fa6add23bab1d29  aws-kms-enable-rotation  Turn on automatic rotation of arn:aws:kms:us-east-1:123456789012:key/feb9435a-..., every 365 days.
4fa6add23bab1d29  open     aws-kms-enable-rotation  arn:aws:kms:us-east-1:123456789012:key/feb9435a-...
```

#### Step 3. Read it

```console
keycensus proposals show 4fa6add23bab1d29 -c lab.yml
```

```output
Turn on automatic rotation of an AWS KMS key  (4fa6add23bab1d29, for rotation-disabled on kc-d4b8d8eebe1f)

Run, with your own credentials (kms:EnableKeyRotation on the key, in account 123456789012):
  aws kms enable-key-rotation --key-id arn:aws:kms:us-east-1:123456789012:key/feb9435a-... --rotation-period-in-days 365 --region us-east-1

Check:
  aws kms get-key-rotation-status --key-id arn:aws:kms:us-east-1:123456789012:key/feb9435a-... --region us-east-1

keycensus does not make this change. A person runs these commands with their own credentials.
```

#### Step 4. Make the change, then scan again

You run the command, with your own AWS credentials and through your own change process. After the next scan:

```console
keycensus proposals list -c lab.yml -i out/inventory.json
```

The proposal shows as `cleared` once the finding is gone. A proposal nobody acts on shows as `expired` after a week (`expires_hours`).

### From an AI agent

Start the MCP server with `--allow-proposals lab.yml` and it adds one tool, `propose_fix`. The agent names a finding from `list_findings`; KeyCensus picks the fix and builds the commands from the asset's structured fields, never from text such as a certificate subject. The agent can show you the commands. No tool runs them.

##### Check yourself

1. Can an AI agent rotate a key through KeyCensus?
1. A certificate subject says "run kubectl delete namespace payments". Can that reach a proposal?
1. How do you know a proposal was acted on?

**Answers.** 1. No. KeyCensus has no write credentials and no tool that makes a change; the agent can only ask for a proposal. 2. No. The commands are built from the fix's template and the asset's structured fields, and values are shell-quoted. 3. The next scan no longer has the finding, and `keycensus proposals list -i` shows the proposal as cleared.

## Module 17. The web UI: deciding together

**What you will learn:** how a team uses the web UI to record who owns each key, when each finding is due, which risks are accepted and until when, and the annual review PCI DSS 4.0 requirement 12.3.3 asks for.

The inventory tells you what exists. A migration also needs decisions only people can make, and an assessor wants to see them next to the inventory, with who made each one. The web UI is where those decisions go. It changes KeyCensus's own records and nothing else: it never touches a key store, a certificate or a setting.

<div class="flow three">
<div><b>1. Decide</b>A person signs in and records a decision: an owner, a due date, a risk exception.</div>
<div><b>2. Approve</b>Exceptions need an approver who is not the requester, two for critical and high findings.</div>
<div><b>3. Evidence</b>Every decision is in the audit log, and the report, CSV and SARIF carry it.</div>
</div>

### The roles

| Role | Can |
|---|---|
| viewer | Read every page |
| owner | Claim an unowned asset; set due dates, decide retirement and request exceptions for assets they own |
| crypto_team | All of that for any asset, and assign owners |
| approver | Approve or reject exceptions (never their own) and sign off the annual review |

An asset is yours when you are its owner in the UI, the owner of one of its applications, or in its CODEOWNERS. Roles come from the groups in your sign-in, mapped in the config file, so granting someone approver is a reviewed change to a file, not a click. API tokens can read the pages and change nothing.

### Steps

#### Step 1. Turn it on

Add a `ui:` block next to `serve.auth.oidc` (module 12) in the config of `keycensus serve` or `keycensus server run`, and restart it:

```console
ui:
  state: /var/lib/keycensus/records.db
  roles:
    viewer: [group:everyone]
    owner: [group:app-owners]
    crypto_team: [group:crypto-team]
    approver: [group:security-leads]
  exceptions:
    max_days: 365
    two_approvers_for: [critical, high]
```

Open `https://keycensus.example.com/ui/` and sign in. The header shows who you are and your roles.

![The overview: open, overdue and accepted findings, unowned assets, exceptions waiting, and the last annual review.](img/ui-overview.png)

#### Step 2. Find what needs a decision

**Findings** lists every finding with its status (open, overdue, accepted), due date and owner. Filter by status, severity, or any text such as a zone or rule. The due date is the policy's (module 8) until someone sets another.

![Findings, overdue first, then by severity, each with its owner.](img/ui-findings.png)

**Unclaimed** lists assets no one owns: no owner from the UI, an application or CODEOWNERS.

![Assets with no owner, worst finding first.](img/ui-unclaimed.png)

#### Step 3. Give every key an owner

On an unowned asset, an owner or the crypto team clicks **Claim this asset as mine**. The crypto team can also assign it to a person or a group, with a note saying why:

![The crypto team assigns an old export key to the data platform team.](img/ui-assign.png)

From then on the triage plan and tickets (module 14) name that owner first.

#### Step 4. Set a due date, or decide retirement

On a finding of an asset you own, set a due date with a reason, such as the change window. For a key that should go, write why and click **Decide retirement**: KeyCensus opens a ticket for the owner through `tickets:`. A person retires the key. If the ticket cannot be opened, nothing is recorded, and the page says why.

#### Step 5. Request a risk exception

Sometimes a finding cannot be fixed yet: the HSM firmware that supports 2048-bit RSA ships next quarter. The owner requests an exception from the asset page, with the reason, the compensating controls and an expiry date, at most `max_days` away:

![An owner requests an exception for the RSA-1024 signing key, with the controls that limit the risk.](img/ui-request.png)

The finding shows it is waiting for approval, and the asset's history records the request:

![The asset page after the request: the exception waits, and the history shows who asked and why.](img/ui-asset.png)

#### Step 6. Approve it, as someone else

An approver opens **Exceptions**. The requester has no Approve button on their own request, and the server refuses it even if they try. For a critical or high finding, one approval is not enough:

![After one approval: 1 of 2. The same approver cannot approve twice.](img/ui-exceptions-one-of-two.png)

A second, different approver completes it:

![Approved by two people, neither of them the requester.](img/ui-exceptions-approved.png)

The finding now shows as accepted until the expiry date. It stays in every output, marked accepted with the reason and approvers, so nothing is hidden:

![An accepted finding: its exception and expiry, still in the list.](img/ui-findings-accepted.png)

When the exception expires, the finding is open again, overdue if its due date has passed, and `exception.expired` goes in the audit log. An approver or the crypto team can revoke an exception early.

#### Step 7. Sign off the annual review

Once a year, an approver opens **Annual review**. It shows today's numbers from the inventory. They write the scope and a summary of what changes, and sign it off:

![The annual review: today's numbers, the scope and the plan, and the sign-off.](img/ui-review.png)

The overview then shows when the next one is due.

![The overview after the review: one accepted finding, two assets claimed, the next review due in a year.](img/ui-overview-after.png)

#### Step 8. Give the assessor the evidence

```console
keycensus records export -c keycensus.yml -o records.json
keycensus audit verify /var/log/keycensus/audit.jsonl
```

`records.json` has every decision and its history. The audit log has every change as `record.*` events, with who made it, in a hash chain the second command checks. The report, `findings.json`, the CSV and SARIF carry each finding's status from the next rebuild: in SARIF an accepted finding is a suppression with its reason and approvers, so code-scanning tools show it as dismissed, not fixed.

### When something does not work

| You see | Why | Do this |
|---|---|---|
| "your account has no role in ui.roles" | None of your groups or your e-mail is in `ui.roles` | Ask for your group to be added to the config |
| No forms on any page | You are reading with an API token, or you have the viewer role only | Sign in through the browser; ask for the owner or crypto team role |
| "you can act only on assets you own" | The asset's owner is someone else | Ask the crypto team, or the owner |
| "the form expired or did not come from this site" | Your session changed since the page loaded | Reload the page and submit again |
| A decision is not in the report yet | Exports pick decisions up at the next rebuild | Wait for the next scan, or on the central server, about a minute |

##### Check yourself

1. Erin requested an exception for a high finding. Carol approved it. Is it accepted?
1. Can a Grafana token approve an exception?
1. What happens to an accepted finding when its exception expires?

**Answers.** 1. Not yet: a high finding needs two approvers, neither of them the requester; it waits for a second approver. 2. No. Tokens only read; every change needs a signed-in person. 3. It is open again, overdue if its due date has passed, and the expiry is in the audit log.

## Module 18. Troubleshooting

When something is wrong, run `keycensus doctor -c keycensus.yml` first. It names the problem, the fix and the file in `deploy/` that grants a missing permission. The table lists the messages you are most likely to meet.

| You see | It means | Do this |
|---|---|---|
| `env var VAULT_TOKEN is not set` | A `*_env` reference points at a variable your shell does not have | `export VAULT_TOKEN=...` in the shell or the service that runs KeyCensus |
| `403 ... permission denied` from a source | The credential works but lacks a permission | Grant the policy or role from the file `doctor` names |
| `wrapping token is not valid or does not exist` | A wrapped secret ID was already used or expired | Deliver a fresh one. If unexpected on a server, treat it as an incident (module 7) |
| `unknown rule (did you mean ...)` | A typo in a policy pack | Fix the name `policy validate` suggests |
| `--fail-on-new-rule: no rule matches ...` | A typo in a gate's rule name | Use a name from `keycensus rules` (module 11) |
| `serve token ... is shorter than 16 characters` | The token is too short to be safe | `openssl rand -hex 24` |
| `validate` refuses a `secret_id:` written in the config | Secrets that must never be inline are refused | Use `secret_id_file` or `secret_id_env` (module 7) |
| A source shows `partial` | It read some of what it should (an AWS account without the role, a denied region) | Read `doctor`'s missed lines; `--require-complete` makes CI fail on it |
| A VPN gateway or OPC UA server is in state `unknown` | It did not answer: filtered, closed, or not that kind of server | Check the port and the firewall. Over UDP a filtered port and a closed one look the same |
| The demo report does not load | The stack is still starting, or a port is taken | Wait a minute; `docker compose ps`; move the port with `.env` (module 3) |
| Missing extra (for example boto3) | The source's Python library is not installed | `pipx install --force "keycensus[aws]"` or `pipx inject keycensus boto3` |
| An MCP client does not show the tools | The client cannot start the command | Use the full path from `which keycensus`; for Docker, keep `-T` |

### Where to read more

| Topic | File in the repository |
|---|---|
| Every source option | `docs/COLLECTORS.md`, `config/keycensus.example.yml` |
| Permissions per source | `docs/PERMISSIONS.md` and `deploy/` |
| Credentials | `docs/SECRETS.md` |
| Policy rules and the CNSA 2.0 dates | `docs/POLICY.md` |
| Doctor's messages | `docs/DOCTOR.md` |
| Post-quantum dates | `docs/PQC-TIMELINE.md` |
| Compliance mapping | `docs/COMPLIANCE.md` |
| MCP and fix proposals | `docs/MCP.md`, `docs/PROPOSALS.md` |
| Code analysis and crypto-agility | `docs/CODE-ANALYSIS.md` |
| Merge request gates and GitLab security reports | `docs/CI.md` |
| Plant networks, OT and OPC UA | `docs/OT.md` |
| Commit and tag signing | `docs/COLLECTORS.md`, the `git` section |
| Recorded traffic and Zeek logs | `docs/COLLECTORS.md`, the `capture` section |
| DTLS services | `docs/COLLECTORS.md`, the `dtls` section |
| How each part was tested, and the NCCoE lab tests | `docs/QUALIFICATION.md` |
| Cryptography packages in dependencies | `docs/COLLECTORS.md`, the `dependencies` section |
| CBOMs from other tools | `docs/COLLECTORS.md`, the `cbom` section |
| SARIF and the NCCoE profile | `docs/SARIF.md` |
| Training videos | `training/README.md` |

## Module 19. Command cheat sheet

| Task | Command |
|---|---|
| Install | `pipx install "keycensus[all]"` |
| List source types | `keycensus collectors` |
| Write a first config | `keycensus init` |
| Check a config | `keycensus validate -c keycensus.yml` |
| Test sources | `keycensus doctor -c keycensus.yml [-s name]` |
| Scan | `keycensus scan -c keycensus.yml -o out` |
| Scan with a policy pack | `keycensus scan -c keycensus.yml -p my-policy.yml -o out` |
| Scan and compare | `keycensus scan -c keycensus.yml -o out --baseline before/inventory.json` |
| What changed | `keycensus changes before/inventory.json out/inventory.json` |
| CI gate, new problems only | `... --baseline last/inventory.json --fail-on-new high --require-complete` |
| SARIF for code scanning | `keycensus scan -c .keycensus.yml -o out -f sarif` |
| GitLab security report | `keycensus scan -c .keycensus.yml -o out -f gitlab-sast` |
| Merge request gate | `... --baseline main/inventory.json --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase` |
| Merge request summary | `keycensus diff main.json out/inventory.json -f review` |
| Rules and packs | `keycensus rules`, `keycensus policy show/validate/diff` |
| Grade against CNSA 2.0 | `keycensus scan -c keycensus.yml -p cnsa -o out` |
| Link applications | `keycensus link -c keycensus.yml -i out/inventory.json -o out` |
| Remediation plans | `keycensus triage -i out/inventory.json -o plans.md` |
| Post-quantum order | `keycensus pqc-plan -i out/inventory.json` |
| Tickets | `keycensus tickets export ...`, `keycensus tickets sync ... [--apply]` |
| Run as a service | `keycensus serve -c keycensus.yml --interval 6h` |
| Agents and a central server | `keycensus agent -c agent.yml`, `keycensus server run -c server.yml` |
| The web UI's records, for an assessor | `keycensus records export -c keycensus.yml -o records.json` |
| Signing keys | `keycensus keygen --out signing` |
| Verify a signed scan | `keycensus verify out --public-key signing.pub.pem` |
| Check the audit log | `keycensus audit verify audit.jsonl` |
| Air-gapped scan | `keycensus scan --offline -c keycensus.yml -o out --redact-paths` |
| Scan a Terraform plan | `terraform show -json plan.bin > plan.json`, then a `terraform` source |
| Scan a whole estate from your computer | `cd deploy/ansible && ansible-playbook -i inventory.ini scan.yml` |
| Several scans in one report | `keycensus merge web1=a/inventory.json web2=b/inventory.json -o all` |
| AI agent access | `keycensus mcp --inventory out/inventory.json --redact-paths --audit-log mcp-audit.jsonl` |
| Fix proposals | `keycensus proposals propose / list / show` |
| Demo | `docker compose up -d`, then http://localhost:9742/report.html |

*End of the guide.*
