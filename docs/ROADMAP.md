# Roadmap

What comes next, in order, and what each item has to prove before it is done. What already shipped is in
[CHANGELOG.md](../CHANGELOG.md); how far each collector has been tested is in
[QUALIFICATION.md](QUALIFICATION.md).

## Stages

Every item moves through four stages. The roadmap names the stage an item has reached, never more.

| Stage | Means |
|---|---|
| planned | Agreed and scoped. No code yet. |
| implemented | Merged, with tests against mocks or recorded responses. |
| integration-tested | Tested against a real implementation of the system it talks to: a real Vault, SoftHSM, OpenLDAP, files made by `keytool` or `ssh-keygen`, a certified OIDC provider, or a vendor emulator where the table says so. |
| field-validated | Run against a real production estate by someone other than the author, with the result reported back. |

## Merged, in the next release

Nothing yet.

## Now: 0.49.0, a page for the board

| Item | Stage | Acceptance criterion |
|---|---|---|
| A page for the board | implemented | One page with "we don't know yet" as its own number, the two dates per vendor and the decisions. Tests cover every vendor status and the trend from one month to the next. |
| `board_summary` over MCP | implemented | The tool returns the numbers of the page; a mistake in the vendor list is named in the answer. |

## Shipped in 0.48.0, what to fix, step by step

| Item | Stage | Acceptance criterion |
|---|---|---|
| What to fix, step by step | implemented | The report, `scan` and `merge` group findings that repeat into steps, with what to do per Docker image and the Compose commands. The commands were run against a real Compose site, which moved from nginx 1.27.5 to 1.30.9. |
| `what_to_fix` over MCP | implemented | The tool returns exactly the report's steps; tests cover older inventories, path redaction and commands too long to send. |
| Examples page | implemented | Every command in [EXAMPLES.md](EXAMPLES.md) runs in the tests, and its output must match the page. |

Next: ready commands for nginx, Apache, HAProxy, SSH, AWS and Kubernetes, in that order.

## Shipped in 0.47.0, NIST's new dates, and several scans in one report

| Item | Stage | Acceptance criterion |
|---|---|---|
| NIST's dates of 30 December 2026 | implemented | Findings, the executive summary, `pqc-plan`, the report and the `nist-pqc` pack use the date of the algorithm and curve found. A test checks the table against the data file NIST publishes with its page ([PQC-TIMELINE.md](PQC-TIMELINE.md#nists-dates-per-algorithm)). |
| `keycensus merge` | implemented | Several `inventory.json` files become one inventory and report. The unit tests and the `ansible` CI job compare finding counts by rule, severity and who can fix it: the merged report has exactly those of its parts ([DIFF.md](DIFF.md#several-scans-in-one-report)). |
| The Ansible playbook on a real server | implemented | The author ran it against his own Ubuntu 24.04 server with 10 Docker images. That run found the bugs this release fixes, and a website with no usable post-quantum key exchange, confirmed fixed by a second scan. Field-validated still needs someone else's estate. |

## Shipped in 0.46.0, infrastructure code and a whole estate from one playbook

| Item | Stage | Acceptance criterion |
|---|---|---|
| Terraform and OpenTofu plans and state | integration-tested | The `terraform` source reads `terraform show -json` and `tofu show -json` output and `terraform.tfstate` files, and runs nothing: KMS, Key Vault, Cloud KMS and Vault Transit keys, certificates from the tls, acme and ACM resources, and the TLS settings of AWS, Azure and Google load balancers, CDNs, API gateways and PaaS services, with hybrid post-quantum key exchange read from ELB `-PQ-`, API Gateway `_PQ_` and CloudFront policies. Private keys kept in state get `terraform-state-private-key`; no secret value is kept. The `terraform` CI job plans with OpenTofu 1.11.2 and the tls, aws and google providers, applies the tls resources and scans the plan, the state JSON and the tfstate file ([COLLECTORS.md](COLLECTORS.md#terraform-terraform-and-opentofu-plans-and-state)). |
| Ansible across an estate | implemented | `deploy/ansible/scan.yml` scans Linux servers (binary copied, run with sudo, removed), Windows servers (temporary virtual environment over WinRM or OpenSSH), F5, NetScaler, VPN gateways, OPC UA servers and any API source from the operator's computer, every server from outside, and reads the parts back as one report. Appliance passwords reach keycensus only through the environment. CI runs it against the runner with a mock BIG-IP and runs the Windows role's steps on a Windows runner; the WinRM connection is not in CI ([deploy/ansible](../deploy/ansible/README.md)). |

## Shipped in 0.45.0, code analysis on real repositories

| Item | Stage | Acceptance criterion |
|---|---|---|
| Code analysis on real repositories | implemented | 24 open-source repositories, four per language, pinned to a commit and split at random into development and held-out before labelling; every reported line and every candidate line in a random sample of files labelled, 3,366 lines, each with its reason. Values copied through local variables followed, with Python's imported hashlib names, Go curves and ML-DSA parameter sets chosen before the call, C#'s `HashAlgorithmName` and `RSA.Create(keySizeInBits:)`, and OpenSSL's one-shot SHA-2. On the held-out repositories recall rose from 42% to 50% (84% to 91% on covered APIs) at 91% precision. The `code-real` CI job re-scores on every change ([CODE-ANALYSIS.md](CODE-ANALYSIS.md#on-real-repositories)). The labels were made with an AI assistant; a second reader has not checked them yet. |

## Shipped in 0.44.0, the web UI with roles

| Item | Stage | Acceptance criterion |
|---|---|---|
| Web UI with roles | integration-tested | Pages under `/ui/` in `serve` and `server run`: findings with their status and due date, unclaimed assets, risk exceptions, the annual 12.3.3 review, agents. Owners, due dates, retirements (a ticket through `tickets:`), exceptions and reviews are recorded as events and in the audit log; roles from OIDC groups; nobody approves their own request, and critical and high exceptions need two approvers; exceptions expire. Tested over HTTP for every cell of the role matrix, CSRF, origins and planted markup, and in headless Chromium in CI ([WEB-UI.md](WEB-UI.md)). |

## Shipped in 0.43.0, server operations

| Item | Stage | Acceptance criterion |
|---|---|---|
| Server operations | integration-tested | Every accepted result is kept for `retention` (90 days) with its signatures; `keycensus server inventory --at` rebuilds the estate as of a past date; `server verify` checks every stored result and, with the audit log, the key that signed it; `server backup` while running and `server restore`. CI backs up a running server, verifies, restores onto the stopped server and checks it takes the next result. The `scale` job measures 50 agents and 100,000 assets and fails over 2 minutes or 3 GB ([AGENT-SERVER.md](AGENT-SERVER.md#scale)). |

## Shipped in 0.42.0, agents and a central server

| Item | Stage | Acceptance criterion |
|---|---|---|
| Agent and server | integration-tested | `keycensus agent` scans one zone and pushes a signed result out; `keycensus server run` takes results only from registered agents, signed with their Ed25519 and ML-DSA-65 keys, for its own name, with a rising sequence number, and only for the sources registered to each agent. A silent or revoked agent's assets are kept, not observed. CI runs a server and two agents in separate network namespaces, each zone refusing inbound connections, with a SoftHSM token, a TLS server and a folder of certificates, and checks replays, a changed byte, another server's name, a stolen source, revocation, an outage, a restart and oversized results ([AGENT-SERVER.md](AGENT-SERVER.md)). |

## Shipped in 0.41.0, HSM readiness for post-quantum

| Item | Stage | Acceptance criterion |
|---|---|---|
| HSM readiness | implemented | The `pkcs11` collector records each token's firmware, hardware and library versions and the post-quantum mechanisms it offers (PKCS#11 3.2), and whether each key was generated on the token and never left it. `hsm-no-pqc-mechanisms` for a token with none. Tested against SoftHSM in CI, and with a simulated PKCS#11 3.2 token offering ML-KEM, ML-DSA and HSS; the CBOM validates against CycloneDX 1.6 and 1.7. |

## Shipped in 0.40.0, read-only, with fix proposals

| Item | Stage | Acceptance criterion |
|---|---|---|
| Fix proposals | implemented | See [AI agent](#ai-agent). |

## Shipped in 0.39.0, DNP3 Secure Authentication in captures

| Item | Stage | Acceptance criterion |
|---|---|---|
| DNP3 Secure Authentication and Modbus/TCP Security | integration-tested | See [UDP and OT links](#udp-and-ot-links). |

## Shipped in 0.38.0, CBOMs from other tools

| Item | Stage | Acceptance criterion |
|---|---|---|
| CBOM import | integration-tested | See [Standards and interoperability](#standards-and-interoperability). |

## Shipped in 0.37.0, VPN tunnels and plaintext protocols in captures

| Item | Stage | Acceptance criterion |
|---|---|---|
| WireGuard and OpenVPN handshakes in captures | integration-tested | See [UDP and OT links](#udp-and-ot-links). |
| Cleartext protocols in captures | integration-tested | See [UDP and OT links](#udp-and-ot-links). |

## Shipped in 0.36.0, DTLS, OpenVPN configurations and IKEv2 post-quantum extensions

| Item | Stage | Acceptance criterion |
|---|---|---|
| DTLS 1.2 and 1.3 | integration-tested | See [UDP and OT links](#udp-and-ot-links). |
| OpenVPN configurations | integration-tested | See [UDP and OT links](#udp-and-ot-links). |
| IKEv2 post-quantum extensions | implemented | See [UDP and OT links](#udp-and-ot-links). |

## Shipped in 0.35.0, recorded traffic, CPE names and the NCCoE lab tests

| Item | Stage | Acceptance criterion |
|---|---|---|
| Traffic captures (passive discovery) | integration-tested | See [UDP and OT links](#udp-and-ot-links). |
| CPE 2.3 names on endpoints | implemented | See [Standards and interoperability](#standards-and-interoperability). |
| NCCoE SP 1800-38B lab tests | integration-tested | See [Collector qualification](#collector-qualification). |

## Shipped in 0.34.0, cryptography packages, OpenPGP key files and the NCCoE SARIF profile

| Item | Stage | Acceptance criterion |
|---|---|---|
| SARIF in NCCoE's common output format | implemented | `fullDescription`, `messageStrings`, `helpUri`, `downloadUri`, and `message.id` with the three arguments SP 1800-38B (preliminary draft) defines ([SARIF.md](SARIF.md#the-nccoe-common-output-format)); SSDF tasks on code findings. |
| OpenPGP key files on disk | implemented | See [Software supply chain and CI](#software-supply-chain-and-ci). |
| Crypto in language dependencies | implemented | See [Software supply chain and CI](#software-supply-chain-and-ci). |

## Shipped in 0.33.0, commit and tag signatures

| Item | Stage | Acceptance criterion |
|---|---|---|
| Commit and tag signatures | integration-tested (real repositories, GnuPG) | The `git` source counts commits and tags by signing format and algorithm, month by month, with one asset per signing key; see [Software supply chain and CI](#software-supply-chain-and-ci). |

## Shipped in 0.32.0, HTTP/3 over QUIC and WireGuard

| Item | Stage | Acceptance criterion |
|---|---|---|
| QUIC and HTTP/3 | integration-tested (aioquic) | `probe_quic` records the group and cipher suite HTTP/3 clients get and `quic-key-exchange-differs` fires when QUIC and TCP disagree; see [UDP and OT links](#udp-and-ot-links). |
| WireGuard | implemented | Tunnels, peers and preshared keys from `wg*.conf`; see [UDP and OT links](#udp-and-ot-links). |

## Shipped in 0.31.0, developer and deploy keys, GitLab security reports and plant networks

| Item | Stage | Acceptance criterion |
|---|---|---|
| GitLab security report | implemented | `-f gitlab-sast` writes `gl-sast-report.json` in GitLab's security report format (schema 15.0.7, validated in the tests against GitLab's published schema): one vulnerability per call site found by the `code` collector, outside tests, and key or certificate files inside the repository, each with the KeyCensus rule as its primary identifier, a CWE where one fits and an id that is stable across runs. Findings on key stores are left out. The GitLab CI job in [CI.md](CI.md) hands it to `artifacts:reports:sast`. Still to do: a run on a GitLab Ultimate project to see it in the security widget. |
| Developer and deploy keys on GitLab and GitHub | implemented (recorded API shapes) | A `github` and a `gitlab` source list members' SSH keys, SSH signing keys and GPG keys and repositories' or projects' deploy keys through the API, with their types (including the hybrid and the experimental post-quantum SSH formats and the OpenPGP post-quantum composites), usage, expiry and last use, so RSA-only keys can be counted and retired. With an administrator's token, the GitLab instance's SSH key restrictions are read, and a policy that still allows DSA or short RSA keys gets `ssh-key-policy-weak`. Still to do: a run against a live organization and instance; FIPS mode is not exposed by GitLab's API. |

## Shipped in 0.30.0, crypto-agility, CNSA 2.0, OPC UA servers and a merge request gate

| Item | Stage | Acceptance criterion |
|---|---|---|
| Crypto-agility per application | implemented (measured on the labelled corpus: 17 of 17 calls read from configuration found, none wrongly) | Each code call records whether its algorithm is written at the call, comes from a constant, is read at run time from configuration (environment variables, configuration files, Spring, .NET, Django and `config` packages, directly or through one assignment) or is not known. `keycensus pqc-plan`, the MCP tool and the report add them up per application, over the repositories it uses, into a verdict: a code change or a configuration change to swap its algorithms. See [CODE-ANALYSIS.md](CODE-ANALYSIS.md#where-the-algorithm-comes-from). |
| CNSA 2.0 policy pack | implemented | `--policy cnsa` turns on `cnsa-not-compliant`: keys, certificates, endpoints (TLS, SSH, IKEv2) and code graded against CNSA 2.0 and the CNSA 1.0 floor; medium for algorithms in neither suite, low for CNSA 1.0, high after the date by which the system's kind must use CNSA 2.0 exclusively. A source (`tags: {cnsa_category: ...}`) or an application (`risk: {cnsa_category: ...}`) declares its kind; otherwise 2033, marked assumed. The pack names the NSA documents its dates come from. |
| OPC UA endpoints | implemented (tested against the asyncua 3.0 server in CI) | An `opcua` source, and `opcua` ports (4840) in the `network` collector, call GetEndpoints on a channel with no security, without a session or sign-in, and record each endpoint's security mode and policy, its user sign-in types and the server certificate. `opcua-no-security`, `opcua-deprecated-policy` (Basic128Rsa15, Basic256) and `opcua-cleartext-sign-in` (high); the RSA-OAEP or ECDH key agreement gets the quantum finding, and ECC_nistP384 is CNSA 1.0. Still to do: a run against a vendor server or PLC, and ECC policies against a real server. |
| Quantum exposure gate per merge request | implemented | `--fail-on-new-rule RULE` (any rule id or pattern) fails a scan or diff when the change adds a finding of that rule since the baseline, whatever its severity, and `--fail-on-quantum-increase` when it adds quantum-vulnerable crypto calls in code (net, outside tests), which one more RSA call where RSA is already used does without adding a finding. With a baseline every scan writes `review.md` for the pull or merge request: the gates' result, calls added and removed by file and line, the net change in quantum-vulnerable calls, new and fixed findings; `diff -f review` writes it from two inventories. [CI.md](CI.md) has the GitHub Actions and GitLab CI jobs, with the baseline taken from the main branch's last scan. |

## Shipped in 0.29.0, approved fixes, code analysis, VPN gateways, post-quantum SSH keys and the P-256 distrust

| Item | Stage | Acceptance criterion |
|---|---|---|
| Fix proposals | implemented | keycensus is read-only toward scanned systems. For `rotation-disabled` on an AWS KMS key and for expiring cert-manager certificates it writes down the commands a person would run, from the finding's structured fields; `keycensus proposals` and the MCP `propose_fix` tool. Until 0.39 keycensus could make these two changes after a signed approval; that was removed in 0.40. |
| Language-aware code analysis | implemented | Calls inside strings and comments do not count; constants (same file, `Class.NAME`, `module.NAME`, imports) and one level of wrapper functions are followed; each call site has a confidence; calls whose algorithm stays a variable are listed as unresolved in the coverage, the report, `doctor` and the MCP `coverage` tool. Precision and recall are measured on a labelled corpus in six languages, against the line-by-line patterns of 0.28, and the test suite fails if [CODE-ANALYSIS.md](CODE-ANALYSIS.md) does not show the current figures. |
| Hybrid post-quantum SSH keys | implemented (tested on keys and sshd from OpenSSH 10.6p1 and keys from 10.5p1) | `ssh-mldsa44-ed25519` keys are read from private key files, `.pub`, `authorized_keys`, `known_hosts` and OpenSSH certificates, and graded as a hybrid like ML-KEM key exchange, not as quantum-vulnerable. The `ssh` and `network` probes list the hybrid host key algorithms a server offers; a server with none gets `quantum-vulnerable-host-key`. A key or host key in the experimental `ssh-mldsa44-ed25519@openssh.com` format (OpenSSH 10.4 and 10.5) gets `ssh-experimental-pq-key`, because OpenSSH 10.6 and GitLab reject it. |
| P-256 CA distrust in Windows, Edge, Apple and Firefox | implemented (unit-tested; the list rebuilt from CCADB on 2026-12-22 with every program: 399 CA keys, 4 roots in Microsoft's program) | The `chrome-p256-ca` finding names every client that rejects the chain and the date it starts: Windows for P-256 roots of the Microsoft Trusted Root Program (2027-02-23), Edge and WebView2 apps, Chrome, Firefox and Apple (2027-03-15), each only where its own root program trusts the CA, from CCADB. Severity turns critical on the earliest date that applies, and `triage` dates the fix by it. The rule id stays. See [CHROME-P256.md](CHROME-P256.md). |
| P-256 roots in the Windows certificate store | implemented | A P-256 root in Root or AuthRoot that Microsoft's program trusts gets `chrome-p256-ca` with the Windows date and the number of certificates in the inventory that chain to it; a private one gets `p256-private-root` (info) until Microsoft says whether the change covers it. |
| TLS 1.3 not offered | implemented | `tls13-not-offered` (info) on a TLS endpoint that answers a TLS 1.3 offer with TLS 1.2; not raised when the scanning host cannot offer TLS 1.3. |
| IPsec and IKEv2 VPN gateways | implemented (tested against strongSwan 6.0.4 with and without ML-KEM) | An `ike` source, and `ike` ports (UDP 500, 4500) in the `network` collector, read what a gateway picks from IKE_SA_INIT before any authentication: encryption, PRF, integrity, Diffie-Hellman group, and ML-KEM as an additional key exchange (RFC 9370). A classical-only gateway gets `quantum-vulnerable-key-exchange`, an ML-KEM one `hybrid-key-exchange`; four more offers find DH groups 1, 2 and 5, groups 22, 23 and 24, DES and 3DES, MD5 and SHA-1 (`ike-weak-algorithm`). At most five IKE_SA_INIT requests per gateway, more only when it asks for cookies; nothing that sets up a tunnel or needs a credential. |

## Shipped in 0.28.0, crypto libraries, OS certificate stores, tickets and migration order

| Item | Stage | Acceptance criterion |
|---|---|---|
| Jira and ServiceNow tickets; GRC export | implemented | `keycensus tickets sync`: one ticket per finding with no duplicates (a fingerprint label or correlation id), closed only when the finding is resolved in a complete scan, held after a partial one; dry run unless `--apply`, every write in the audit log. `keycensus tickets export`: CSV and an OSCAL 1.1.2 POA&M. See [TICKETS.md](TICKETS.md). |
| Risk-based PQC migration plan | implemented | `keycensus pqc-plan` ranks applications by Mosca's X + Y > Z with data classification, years confidential, exposure, post-quantum support, owner and effort, and says why each ranks where it does and which values were assumed. In the report and the MCP `pqc_plan` tool. See [PQC-TIMELINE.md](PQC-TIMELINE.md#migration-order). |
| Crypto library versions in programs and images | implemented | The `crypto-libs` collector reads the OpenSSL, LibreSSL, BoringSSL, GnuTLS, NSS, wolfSSL, Mbed TLS and Go crypto/tls version a program, folder or container image carries, says whether it can do X25519MLKEM768 and whether OpenSSL is past its end of support. See [COLLECTORS.md](COLLECTORS.md#crypto-libs-crypto-libraries-in-programs-and-container-images). |
| macOS Keychain and Windows certificate store | implemented | `keychain` and `windows-certstore` list the certificates and, for each private key, whether it is exportable and in hardware where the OS says; keys match certificates and copies elsewhere by public key. Enterprise roots added by an admin, MDM or Group Policy are yours to fix. |
| Who can fix it | implemented | Each finding says whether the fix is yours, a public CA's, the OS vendor's or a product vendor's, with the reason. The report, the executive summary, triage and the MCP tools put yours first, so trust-store roots do not bury what you can act on. See [POLICY.md](POLICY.md#who-can-fix-it). |

## Shipped in 0.27.0, AI agent access, triage, PCI DSS scope and CMDB owners

| Item | Stage | Acceptance criterion |
|---|---|---|
| Executive summary in plain words | implemented | The report opens with what to fix now, what to plan, what is done and what was not checked. Red is for critical and high findings only, and a failed or empty scan never reads as an all-clear. |
| CA certificates counted apart | implemented | The headline share covers your own keys and certificates; CA certificates are counted next to it and stay in the dated rows. |
| Certificate lifetimes by issue date | implemented | `cert-long-validity` uses the CA/B Forum limit in force on the day a certificate was issued (398, 200, 100, 47 days). |
| Weak today, apart from quantum | implemented | 3DES, DES, RC4 and the other old ciphers have their own class and are due now; they no longer count in the post-quantum figures. |
| AI agent access over MCP, read-only | integration-tested (a session through the official MCP Python SDK client) | `keycensus mcp` serves the inventory as nine read-only tools (summary, search, one asset, findings, rule, coverage, PQC dates, changes, triage). No tool can scan, connect to a source or change anything; text from scanned systems is marked untrusted, stripped of control characters and cut to 300 characters; `--redact-paths` and `--audit-log` work as they do for scans. See [MCP.md](MCP.md). |
| Triage and remediation plans | implemented | `keycensus triage` and the MCP `triage` tool: from an asset's findings to a plan with the owner (linked applications, CODEOWNERS), the blast radius (applications, `used_by`, audit-log callers, copies, relationships, code locations), the due date and why, related findings to fix together, steps, a done-when check and a draft ticket. Read-only, and built from inventory.json alone with no model, so the same scan always gives the same plan. See [TRIAGE.md](TRIAGE.md). |
| PCI scope for 4.2.1.1 and 12.3.3 | implemented | Sources, endpoints (`pci_scope_endpoints`) and applications tagged with `pci_scope` get their own report section: the keys and certificates (4.2.1.1) and the protocols, cipher suites and algorithms (12.3.3) in scope, each with its purpose and where it is used. Untagged endpoints are counted and named, and the section says the scope is not complete until each is tagged in or out. See [PCI-SCOPE.md](PCI-SCOPE.md). |
| Owners from the CMDB | implemented | A ServiceNow CMDB export (CSV or JSON) read as applications with owners, matched to assets by hostname, application id or tag, and cloud account. The report counts matched, ambiguous and unmatched assets and lists the last two; an ambiguous match is never picked. See [LINKING.md](LINKING.md#owners-from-the-cmdb). |
| Link helper in the report | implemented | On an unlinked key or certificate in `report.html`, type an application and an owner and copy the `applications:` entry. A test loads the generated entry and checks that the `unlinked-asset` finding clears. The page changes nothing. |
| Old TLS versions: refused, or not tested | implemented | When the local OpenSSL will not offer TLS 1.0 or 1.1, the `tls` collector lists them as not tested, with an info finding, instead of reporting them as not accepted. |
| Certificate Transparency rate limits | implemented | With no Cert Spotter API key, the first 429 ends the source, and the error and `doctor` both name the key setting. |
| A reason for every ignored line | implemented | `keycensus:ignore` takes a reason, the report lists every ignored line with it, and the `ignore-without-reason` rule makes a missing reason a finding. |
| 3D map with every source | implemented | The map and the README animation show all nineteen sources, PCI DSS scope, triage and the MCP output. |
| PCI DSS 4.2.1.1 in the control catalogue | implemented | `ct-unexpected-issuer` cites it, and docs/COMPLIANCE.md says what evidence the inventory gives and what it cannot know. |

## Shipped in 0.26.0, Atalla payment HSMs

| Item | Stage | Acceptance criterion |
|---|---|---|
| Atalla payment HSMs | implemented | Each unit's MFK and pending MFK check digits, identity and self test over the host port with read-only commands; units of one fleet on different MFKs, or off the ceremony record, are critical findings; an AKB key inventory reconciled on every unit with `7E`. CI runs it against the atalla-hsm-toolkit's mock fleet, including a unit on the wrong MFK. |

## Shipped in 0.25.0, F5 BIG-IP and NetScaler

| Item | Stage | Acceptance criterion |
|---|---|---|
| F5 BIG-IP | implemented | Every certificate and key in every partition over iControl REST with an Auditor user, GET only; HSM keys (`fips`, `netHSM`) marked hardware-backed; the virtual servers serving each certificate and key in `used_by`, through the client and server SSL profiles; certificate fingerprints that join the `tls` collector's view of the same virtual server. Refused profile or virtual server reads are optional permissions with a remedy. |
| NetScaler | implemented | Every certificate-key pair over NITRO with the read-only command policy, GET only; FIPS and external HSM keys marked hardware-backed; the bound SSL virtual servers in `used_by`; with `read_certificates`, the certificate parsed in full and the pair's key matched to copies elsewhere. |

## Shipped in 0.24.0, private key exposure, offline scans, post-quantum signatures

| Item | Stage | Acceptance criterion |
|---|---|---|
| Copies of a private key | integration-tested | One private key found in two or more places (files, keystores, secrets, code, an HSM) gets `private-key-copied` on every copy, naming the others. CI checks it on keys made by openssl across two sources. |
| Who can reach a key file | integration-tested | A private key file every account can read gets `private-key-world-readable` (file and parent directory bits checked); a key with no passphrase in a home directory or git working tree gets `private-key-no-passphrase`; server keys in system folders do not. CI checks both on keys made by openssl and ssh-keygen. |
| Offline scans | integration-tested | `scan --offline` refuses network sources, secret-store references and timestamps before it starts, and refuses IP connections and DNS while it runs. CI runs it in an empty network namespace under strace and finds no IP traffic, and the same check catches a scan that connects. See [OFFLINE.md](OFFLINE.md). |
| Path redaction | implemented | `--redact-paths` leaves no path in any output (JSON, CBOM, CSV, HTML, SARIF, diff), keeps surrogates stable between scans, and optionally keys them with an HMAC. |
| Post-quantum scan signatures | implemented | `keygen` makes an Ed25519 and an ML-DSA-65 key; every signed scan carries both signatures; `verify` checks each key given and `--require-ml-dsa` fails without the post-quantum one. |

## Shipped in 0.23.0, Vault AppRole for keycensus's own credentials

| Item | Stage | Acceptance criterion |
|---|---|---|
| Vault AppRole | integration-tested | keycensus logs in to Vault with AppRole (role ID and secret ID from files or variables, optionally response-wrapped), reads every credential it needs from KV, logs in again before the token expires or when Vault revokes it, and refuses a secret ID written in the config. The compose test logs in with a wrapped secret ID against Vault 1.18, scans Vault with a token it read from KV, and checks that a used wrapping token fails with the remedy and without the value. See [SECRETS.md](SECRETS.md). |

## Shipped in 0.22.0, Chrome's P-256 CA distrust

| Item | Stage | Acceptance criterion |
|---|---|---|
| Chrome P-256 CA distrust | implemented | Every certificate whose chain includes a P-256 CA key Chrome trusts gets `chrome-p256-ca`, high until 2027-03-15 and critical from then, matched against a list built from CCADB with the key type read from each certificate; P-256 CAs found in the inventory count when a Chrome-trusted CA issued them; private CAs get nothing. The TLS collector records the chain the server sends (Python 3.13+). See [CHROME-P256.md](CHROME-P256.md). |

## Shipped in 0.21.0, init and packaging

| Item | Stage | Acceptance criterion |
|---|---|---|
| `keycensus init` | implemented | Asks which sources you run (marking the ones the machine looks set up for), asks only the settings a first scan needs, writes the config with secrets as environment variable references, tests every source with `doctor`, names the extra a missing library needs, and runs the first scan. See [INSTALL.md](INSTALL.md). |
| `pipx install keycensus`, Homebrew, single-file binaries | integration-tested (PyPI, binaries), implemented (Homebrew tap) | A `v*` tag builds the wheel, the sdist and single-file binaries for Linux x86_64 and macOS arm64, installs each on a clean machine with no Python on the path and runs `init` and a scan with it, publishes to PyPI by trusted publishing and attaches the binaries, checksums, provenance and a Homebrew formula to the release. The v0.22.0 release ran it end to end: both binaries passed on GitHub's runners and 0.22.0 is on PyPI. The Homebrew formula is generated with each release; the tap repository is the step left. |

## Shipped in 0.20.0, SARIF and observed use against a real Vault

| Item | Stage | Acceptance criterion |
|---|---|---|
| SARIF output | implemented | `-f sarif` and `/findings.sarif` validate against the OASIS SARIF 2.1.0 schema; code findings point at file and line, relative to the scan directory; key store findings carry a logical location; fingerprints are stable across runs; severities map to GitHub's `security-severity` bands. See [SARIF.md](SARIF.md). |
| Observed use against a real Vault | integration-tested (Vault) | The compose smoke test turns on Vault 1.18's file audit device, makes Transit calls with two tokens (one of them refused), and checks that `keycensus usage` attributes each call to the right token, policy and key, lists the authorised policy that made no call, and raises `key-not-used` for an idle key. CloudTrail, Key Vault and Cloud Audit Logs stay tested on recorded samples. |

## Shipped in 0.19.0, observed use

| Item | Stage | Acceptance criterion |
|---|---|---|
| Observed use from audit logs | implemented | CloudTrail, Vault audit device, Azure Key Vault `AuditEvent` and Google Cloud Audit Logs are read from files and matched to keys; each key reports who called it, which operations, how many calls, refused calls, first and last call, and the window, apart from "allowed to use" (`used_by`) and "declared" (`applications`). Each caller is compared with the authorised consumers, and authorised consumers that made no call are listed. A key no log covers is reported as unknown, not unused. Tested with recorded log samples. See [OBSERVED-USE.md](OBSERVED-USE.md). |

## Shipped in 0.18.0, asset identity and relationships

| Item | Stage | Acceptance criterion |
|---|---|---|
| Asset identity and relationships | implemented | The same certificate seen in a file, a Kubernetes secret and on a TLS endpoint is one asset with three observations: certificates by fingerprint, keys by public key, AWS multi-region keys by key id. Certificate-to-key (`certifies`), certificate-to-issuer (`issued-by`) and Azure certificate-to-key (`backed-by`) relationships, and key versions per identity. The CBOM has one component per identity with each place as an evidence occurrence; the report, the executive summary and the metrics count distinct assets; a copy going away is not a deletion. Wrapping-key links are not covered: no collector reports them yet. See [IDENTITY.md](IDENTITY.md). |

## Shipped in 0.17.0, versioned policy packs

| Item | Stage | Acceptance criterion |
|---|---|---|
| Versioned policy packs | implemented | Each pack has a version, an effective date, references, applicability and a review date, and every scan records the exact pack version and digest; every finding records the pack that produced it. Rules can take effect on a date and change severity on a schedule (the `nist-pqc` pack uses NIST IR 8547's dates). `keycensus diff` says whether a finding changed because of the asset, the policy or time. See [POLICY.md](POLICY.md). |

## Shipped in 0.16.0, Kubernetes in CI

| Item | Stage | Acceptance criterion |
|---|---|---|
| Kubernetes against a real cluster | integration-tested | The collector runs in CI against kind with cert-manager: a TLS secret mounted by a Deployment, an Opaque secret with a key, a Certificate with `rotationPolicy: Never`, and a namespace the service account may not read. RBAC is `deploy/kubernetes/keycensus-reader.yaml` narrowed to RoleBindings. The scan must find each asset and nothing from the forbidden namespace, and `doctor` must name that namespace and the file. |
| CBOM components that Dependency-Track does not merge | integration-tested | Asset components carry their source as `group`; the Dependency-Track job fails if any asset component is merged on import. |

## Shipped in 0.15.0, Dependency-Track round-trip

| Item | Stage | Acceptance criterion |
|---|---|---|
| Downstream ingestion tests | integration-tested | A CBOM with applications, relationships and findings is uploaded into Dependency-Track 5.1 in CI, exported back and compared; the job records what survives (components, properties, dependency edges) and what does not (`cryptoProperties`, findings), and checks that 4.14 refuses the import instead of half doing it. |

The job has passed on GitHub Actions since 0.16.0, against Dependency-Track 5.1.2 and 4.14.6, which also
makes CycloneDX 1.7 below integration-tested: a real tool reads keycensus's 1.7 output.

## Shipped in 0.14.0, doctor

| Item | Stage | Acceptance criterion |
|---|---|---|
| `keycensus doctor` | integration-tested | For each source: what it reached, which scopes were partial and why, which permission is missing and the file that grants it. Runs the sources or reads an existing inventory.json. CI runs it against the compose demo (a real Vault and SoftHSM), and with a Vault token whose policy lacks one PKI path. See [DOCTOR.md](DOCTOR.md). |
| Coverage for Vault, PKCS#11, AD CS, CipherTrust, KeySafe 5 | implemented (Vault, AD CS, CipherTrust, KeySafe 5), integration-tested (PKCS#11, SoftHSM) | Vault mounts and items, PKCS#11 tokens and objects, AD CS directory and exports, CipherTrust and KeySafe 5 listings report what they scanned and what they could not, so a denied mount or a missing export makes the source partial instead of failed or silently short. |

## Shipped in 0.12.0, trustworthy results

The question each release should answer better: what did we inspect, what did we miss, and what evidence
supports each finding.

| Item | Stage | Acceptance criterion |
|---|---|---|
| Scan states (complete, partial, failed) per source and per scan | integration-tested (files), implemented (cloud, Kubernetes) | `inventory.json`, the report, the console and `/metrics` show the state of every source. |
| Finding lifecycle that cannot be closed by an outage | integration-tested | An outage, a lost permission or a partial scan never makes an asset "removed" or a finding "resolved". Missing assets from a failed or unscanned scope are carried forward as not observed, with their last observation time, and their findings stay open as "not re-verified". A real deletion in a fully scanned scope still counts. |
| Coverage within a source | implemented | AWS (accounts, regions, keys), Azure (subscriptions, vaults), GCP (projects, locations), Kubernetes (namespaces, cert-manager), files (paths, files) and CT (domains) report expected, scanned, denied, unavailable and failed counts, and denied optional permissions. When the total cannot be discovered, it says so instead of showing a percentage. |
| `--require-complete` CI gate | integration-tested | `keycensus scan --require-complete` exits 6 unless every source scanned its whole scope. |
| FIPS claims backed by evidence | implemented | keycensus never states a FIPS 140 standard or level without a CMVP certificate number in the source's `fips_evidence`. A vendor claim alone is `certificationLevel: unknown`. |

Voltage reads export files and stays complete-or-failed.

## Next

### Findings

| Item | Stage | Acceptance criterion |
|---|---|---|

Microsoft will publish an updated quantum-safe plan and roadmap in late January 2027, after moving its target for its own critical products and services to the end of 2027. Dates in it that change Windows, AD CS or TLS defaults will be added here.

### UDP and OT links

Migration plans tend to cover TLS on TCP, SSH and IPsec, and miss what runs over UDP or on plant networks.
These rows close that gap, most useful first.

| Item | Stage | Acceptance criterion |
|---|---|---|
| QUIC and HTTP/3 | implemented | `probe_quic` on the `tls` source sends a QUIC v1 Initial and records the TLS 1.3 group and cipher suite HTTP/3 clients get, with the QUIC version and whether the server sent a Retry; `quic-key-exchange-differs` when QUIC and TCP disagree on post-quantum key exchange. Tested against aioquic, hybrid and classical, with and without Retry. Not yet: the certificate over QUIC (it needs the full handshake), QUIC version 2, nginx and Caddy in CI. |
| DTLS 1.2 and 1.3 | integration-tested (OpenSSL 4.1 and 3.0) | A `dtls` source probes UDP endpoints (VoIP and WebRTC, OpenConnect and AnyConnect VPNs, CoAP on IoT gateways) and records the version, cipher suite, key exchange group (ML-KEM in DTLS 1.3 included) and the DTLS 1.2 certificate, answering HelloVerifyRequest and HelloRetryRequest cookies, with whether DTLS 1.0 is still accepted; the TLS rules apply. The `network` source probes ports marked `dtls`, and the `capture` source reads DTLS from recorded traffic. Tested against OpenSSL 4.1 (the first release with DTLS 1.3) and 3.0. Not yet: a VoIP gateway, a VPN concentrator, a CoAP device. |
| WireGuard | implemented | The `files` source reads `wg*.conf` and `wireguard/*.conf`: one protocol asset per tunnel with its peers and whether each has a preshared key, and the interface's private key; every tunnel gets `quantum-vulnerable-key-exchange`, with advice that depends on the preshared keys. Not yet: `wg show` on a running host, NetworkManager and systemd-networkd files. |
| OpenVPN configurations | integration-tested (OpenVPN 2.6.19) | The `files` source reads `*.ovpn` and `openvpn/*.conf`: one protocol asset per configuration with its data channel ciphers, TLS groups and minimum version, compression and control channel protection; the inline certificates and key; and each `tls-auth`, `tls-crypt`, `tls-crypt-v2` or static key, by digest only. `quantum-vulnerable-key-exchange` when `tls-groups` is classical, `openvpn-weak-setting` for BF-CBC, MD5, TLS 1.0/1.1, compression or static-key mode. |
| IKEv2 post-quantum extensions | implemented | `ike-pq-extensions-missing` (info) when a gateway does not agree to IKE_INTERMEDIATE (RFC 9242) or IKE fragmentation (RFC 7383), which carry ML-KEM key shares and ML-DSA signatures; from the `ike` probe, and from captures where the client offered them. |
| WireGuard and OpenVPN handshakes in captures | integration-tested (OpenVPN 2.6, wireguard-go) | The `capture` source recognises OpenVPN (UDP and TCP, on any port) and WireGuard handshakes: one asset per server with the sessions per control channel protection (`none`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`), and the TLS handshake inside OpenVPN read when it is not encrypted, so the key exchange rules apply. Tunnels nobody wrote down show up next to the configured ones. |
| Cleartext protocols in captures | integration-tested (http.server and net-snmp live; FTP, SMTP, Telnet, LDAP and Modbus servers recorded) | The `capture` source reports servers seen speaking HTTP, FTP, SMTP, Telnet, LDAP, SNMP v1/v2c or Modbus/TCP with no TLS (`cleartext-protocol`), and credentials sent in the clear (`cleartext-credentials`), with session counts only. Sessions upgraded with STARTTLS, HTTP redirects to HTTPS and CRL or OCSP downloads are not counted. |
| DNP3 Secure Authentication and Modbus/TCP Security | integration-tested (DNP3 SAv5 from cB-Sigma/dnp3) | Read passively from captures, never probed: each DNP3 outstation with and without Secure Authentication v5, its MAC, key wrap and update key change methods, and aggressive mode; `cleartext-protocol` for DNP3 without SA, `dnp3-sa-weak-algorithm` for SHA-1 and RSA-1024. TLS on port 802 is named Modbus/TCP Security and on 19999 DNP3 over TLS. Not yet: DNP3 over UDP, SAv6, Modbus Security client roles, and the DNP3 XML Device Profile's security section (its schema is for DNP Users Group members). |
| Traffic captures (passive discovery) | integration-tested (tcpdump, OpenSSH, Zeek 9.0) | A `capture` source reads pcap and pcapng files and Zeek `ssl.log`, `ssh.log`, `x509.log` and `quic.log`, and records the TLS, SSH, IKEv2 and QUIC versions, key exchange groups, cipher suites, signature algorithms and certificates seen, per server, without sending anything, with how many clients offered a post-quantum group the server turned down. Tested on traffic recorded in CI with tcpdump, and on Zeek's logs of it, as NCCoE SP 1800-38B (preliminary draft) tests C.1 and C.2 do with replayed captures. Not yet: a large real capture. |

### Software supply chain and CI

Questions a development team asks on every merge request: which algorithms does this change add, where, which
dependency brings them in, and does it raise or lower our quantum exposure?

| Item | Stage | Acceptance criterion |
|---|---|---|
| Commit and tag signatures | implemented | A `git` source reads local clones and reports how commits and tags are signed (OpenPGP, SSH including the ML-DSA hybrid, X.509 from gitsign) with counts per month and per algorithm, one asset per signing key, and the keys in allowed-signers files; `git-signature-weak-hash` and `git-commits-unsigned`. Tested on real repositories with GnuPG. Not yet: signatures from ssh-keygen and gitsign themselves in CI. |
| Crypto in language dependencies | implemented | A `dependencies` source reads lockfiles (npm, Yarn, pnpm, Poetry, uv, Pipfile, requirements, Gradle, POM, go.mod, NuGet, Cargo) and CycloneDX SBOMs, and matches them against a list of cryptography packages with the algorithms each brings and the first version with ML-KEM or ML-DSA. Each package is a `library` asset whose consumer is the project; three `crypto-dependency-*` rules. Not yet: a longer package list, SPDX SBOMs. |
| OpenPGP key files on disk | implemented | The `files` source reads `.asc`, `.gpg`, `.pgp`, keyrings and `pubring.kbx`: each primary key and subkey with its algorithm, size, usage flags, expiry and revocation, and for exported secret keys whether a passphrase protects them. Tested with keys GnuPG makes in CI. |

### AI agent

Read-only access over MCP and triage plans shipped in 0.27.0. An agent can propose a fix, written down as
the commands a person would run ([PROPOSALS.md](PROPOSALS.md)); keycensus itself never changes a scanned
system.

| Item | Stage | Acceptance criterion |
|---|---|---|
| More fix proposals | planned | Written down the same way, never run: turn on Azure Key Vault and Google Cloud KMS key rotation. Each built from structured fields, with a test that planted text changes nothing. |

### Collector qualification

| Item | Stage | Acceptance criterion |
|---|---|---|
| Live Azure Key Vault and GCP KMS runs in CI | implemented (harness only) | The OIDC harness in [INTEGRATION-TESTS.md](INTEGRATION-TESTS.md) runs on a schedule against real accounts, and its last result is published. Until then both collectors stay "implemented". |
| PKCS#11 against a vendor HSM | planned | A scan of a real Luna, nShield or CloudHSM partition, with the attributes it refused to read written down in QUALIFICATION.md. So far the collector has only met SoftHSM. |
| Kubernetes on a managed cluster | planned | A run against EKS, AKS, GKE or OpenShift with the shipped read-only RBAC. |
| Cloud organization discovery live | planned | One real AWS organization, Azure tenant and GCP folder, with the coverage counts checked by hand. |
| CipherTrust and KeySafe 5 field mappings | planned | A redacted response from a real appliance, checked into the test fixtures. |
| Atalla against a real unit | planned | `9A ID`, `9A KEY` and `9A CRYPTO` replies and a few AKB headers from a real AT1000 or Ax160, redacted, checked into the test fixtures. |
| F5 BIG-IP and NetScaler against real appliances | planned | A redacted `ssl-cert`, `ssl-key`, profile and virtual server listing from a BIG-IP, and `sslcertkey` and bindings from a NetScaler, checked into the test fixtures. |
| AD CS against a live forest and CA export | planned | A run against a lab forest, with a real `certutil -view` export. |
| NCCoE SP 1800-38B lab tests | integration-tested | Tests C.1 to C.8 of the preliminary draft (Appendix C) run in CI on Ubuntu and Windows: traffic replay for TLS 1.2 and SSH (with tcpdump and Zeek), the keystore set made by OpenSSL, keytool, ssh-keygen and gpg, the TLS libraries host programs ship, and the Java dataset in a pull request through the gate; results in [QUALIFICATION.md](QUALIFICATION.md#nccoe-sp-1800-38b-lab-tests). Not yet: the guide's own campus TLS and AZSecure SSH captures, its Windows 11 application set, and the z/OS tests (Appendix D), which need a mainframe. |

### Standards and interoperability

| Item | Stage | Acceptance criterion |
|---|---|---|
| CycloneDX 1.7, keeping 1.6 | integration-tested (0.13.0; read back by Dependency-Track 5.1.2 in CI) | `--cbom-version 1.7` output validates against the 1.7 schema; algorithm names are normalised with the CycloneDX Cryptography Registry. |
| NIST / CISA minimum elements | planned | A mapping table from the CBOM to the minimum elements, once the guidance under EO 14412 is published. |
| CPE 2.3 names on endpoints | implemented | Network assets carry CPE 2.3 names, as NCCoE SP 1800-38B (preliminary draft) lists them for network discovery, wherever the scan read the product: SSH banners (from the `ssh`, `network` and `capture` sources), HTTP `Server` headers (`probe_http`), F5 BIG-IP and NetScaler versions, OPC UA product URIs. Vendor and product names follow NVD; an unknown product gets none. In the CBOM as the component's `cpe` ([CBOM.md](CBOM.md#cpe-names)). Not yet: OPC UA server versions (they need a session), and matching the names against NVD in keycensus itself. |
| CBOM import | integration-tested (CBOMkit-theia) | A `cbom` source reads CycloneDX 1.6 and 1.7 CBOMs other tools wrote: certificates, keys, protocols, standalone algorithms and cryptography libraries, with the producing tool and file on each asset, graded by the same policy. Certificates without a fingerprint join the same certificate found by another source by public key, names and validity. |
| A CWE for quantum-vulnerable algorithms | watching | NCCoE proposed "Use of a quantum-vulnerable algorithm" as a child of CWE-327. When MITRE assigns a number, the GitLab report and SARIF tags use it for the quantum rules instead of CWE-327. |
| NCCoE SP 1800-38B final | watching | The guide is a preliminary draft (December 2023). When the final version or a later draft changes the common output format, SARIF follows it. |

## Then: teams and scale

Built on the 0.12.0 lifecycle, so an outage can never close a ticket or drop a finding out of the plan.

| Item | Stage | Acceptance criterion |
|---|---|---|
| Agent and server | implemented | See [Shipped in 0.42.0](#shipped-in-0420-agents-and-a-central-server) and [AGENT-SERVER.md](AGENT-SERVER.md). |
| Web UI with roles | implemented | See [Shipped in 0.44.0](#shipped-in-0440-the-web-ui-with-roles) and [WEB-UI.md](WEB-UI.md). |
| Operational requirements | implemented | Enrollment, revocation, replay protection and offline buffering shipped in 0.42.0; retention, backup and restore, verification of stored results and a measured scale limit shipped in 0.43.0 ([AGENT-SERVER.md](AGENT-SERVER.md)). |

## Later

| Item | Stage | Acceptance criterion |
|---|---|---|
| A second reader for the real-repository labels | planned | Someone other than the first labeller checks a random fifth of the labels in tests/fixtures/code-real; the disagreement rate is published next to the table, and every disputed label is settled in the TSV. |
| The false results found on held-out code | planned | OpenSSL curve constants in `case` labels, comparisons and `#define`, Go's `Sum` on a hash created earlier, and OpenSSL's `_Final` calls are not reported; measured on four new held-out repositories, so the fix is not judged on the code it was made from. |


## Language

keycensus stays in Python. It spends its time waiting on HSMs, APIs and networks, so a rewrite would cost
months of features for little speed. If the agent needs a small static binary, that one component may be
written in Go.
