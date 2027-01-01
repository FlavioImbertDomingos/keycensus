# Changelog

## Unreleased

- New guide for a program manager, [Try KeyCensus, step by step](docs/Try-KeyCensus.pdf): install it, make the example
  board page, check one website, and list your own vendors.

## 0.49.0 — 2027-01-01

A page for the board, and the vendors only they can answer for.

- New `keycensus board`: one page for a board or a steering group ([docs/BOARD.md](docs/BOARD.md)). It opens with
  "We don't know yet" as a number of its own, says what NIST's dates affect, and lists what there is to decide.
  `board.json` keeps the earlier numbers, so the page shows whether they go down.
- New `vendors.yml`, a list you keep of the vendors only they can answer for. Each has one person's name and two
  dates: the day the contract notice is due and the day a replacement would have to start. The earlier one is the
  deadline, and a vendor that has not answered by then counts as unknown, never as fine.
- New MCP tool `board_summary`, with the same numbers. `keycensus mcp --vendors vendors.yml` includes the vendors.
- The Docker Compose commands in the steps now say first which line to change. Without that change they update
  nothing.
- [COMPLIANCE](docs/COMPLIANCE.md) maps the New York DFS alert of 31 December 2026 to what keycensus gives you.

## 0.48.0 — 2026-12-31

The report says what to fix, step by step, and an AI assistant can read you the same list.

- The report opens with "What to fix, step by step": findings that repeat are one step, with a line for each
  place. An old OpenSSL in twenty Docker images is one step with twenty rows: the image, what it carries, the
  servers it is on and the containers that use it. The summary counts those rows, and `keycensus scan` and
  `keycensus merge` print the same steps. In `inventory.json` they are `executive.fixes`.
- Each image has its own "what to do": the image to move to, by its name or by the base image it was built on, and
  for a Compose service the commands to run. Images that hold data say to back up first and get no commands.
  keycensus runs none of them.
- SSH keys on Ed25519 or P-256 are told when they can move (OpenSSH 10.6 or later on both ends) and how.
- Findings on a library in a Docker image name the image, and the findings table shows where each asset is.
- `crypto-libs` source: `containers: true` records which containers on the host use each image. An old OpenSSL in
  an image nothing uses is the new rule `crypto-library-unused-image` (low). The Ansible playbook sets it.
- New rule `ca-bundle-expired-root` (low): an expired public root in a trust store or CA bundle that is someone
  else's to update. It was `cert-expired` (critical), which is for certificates you use.
- CA bundles inside any Python package (`grpc`, `stripe`) count as the package's to fix.
- `key-exportable` no longer fires on an SSH server's host key, which has to be a file.
- New MCP tool `what_to_fix`: the report's steps, with what to do for each place and the commands a person would
  run. It works on inventories from older versions too. A command that is too long to send whole is left out.
- A weak crypto call in code is listed in the steps with its file and line.
- New page [docs/EXAMPLES.md](docs/EXAMPLES.md): five questions with the command that answers each one, on made-up
  servers in `docs/examples`. The tests run every command on the page and compare the output.
- `--redact-paths` also hides the Docker Compose folders in those commands.
- Documentation: new screenshots of the report, the README and MCP page cover the steps, and the training guide no
  longer says keycensus can run a fix after approval (it has not since 0.40.0).

## 0.47.0 — 2026-12-31

NIST's new dates, and the algorithms the U.S. agencies say to move first (both published 30 December 2026);
several scans in one report; and what a first run on a real server turned up.

- **NIST's dates changed.** Findings, the executive summary, `pqc-plan`, the report and the `nist-pqc` pack now
  use the date of the algorithm and curve found. Curves under 384 bits (P-256, Ed25519) are deprecated now, and
  disallowed after 2027. RSA, P-384 and larger, and safe-prime DH are deprecated after 2028, and disallowed after
  the end of 2032. Before, everything had the dates of IR 8547, 2030 and 2035. X25519, which NIST does not name,
  is dated by its size, and the finding says so. A test checks the table against NIST's data file.
- **`quantum-vulnerable` is medium for curves under 384 bits** in the default pack (it stays low for RSA and
  P-384), so a gate on medium findings can start failing on P-256 and Ed25519 keys and certificates. The new rule
  setting `curves_below_384` changes it; a pack that sets the rule's `severity` keeps its own.
- New rule `pairing-based-crypto` (high): BLS12-381, BLS12-377 and BN254 libraries imported in Python, Go and
  JavaScript code, and packages in lockfiles that exist for them (blst, py-ecc, gnark-crypto and others).
- `weak-algorithm` now covers DSA at every key size (high). NIST disallows signing with it; a key that only
  verifies keeps the `quantum-vulnerable` finding.
- `ike-weak-algorithm` finds Diffie-Hellman groups 22, 23 and 24, whose parameters NIST disallows, with one more
  request per gateway. Its advice no longer suggests groups 19 and 31.
- `ike`: VPN gateways older than RFC 9370 (strongSwan before 6.0, for example) are read. They reject any proposal
  that names an additional key exchange, so a healthy one was reported as refusing every offer.
- `pqc-plan`: Z is the end of 2032 by default (was 2035), and an application whose move would finish after NIST
  disallows an algorithm it uses is flagged (`late_for_nist`, `nist_disallowed_after`).
- **Renamed milestone:** `disallowed-2035` is now `disallowed-2032` in `inventory.json` and in the
  `keycensus_pqc_milestone_*` metrics, and `small-curves-2027` is new. Update alerts that name the old one.
- New command `keycensus merge`: several scans' `inventory.json` files as one inventory and report, with every
  asset and finding the parts have. `deploy/ansible` uses it for the combined report, which was read back from
  CBOMs and lost what CycloneDX does not carry: Go programs, end-of-support dates, SSH host key findings, and
  which findings belong to the operating system's vendor. A second run no longer counts the last combined report.
- `deploy/ansible`: an inventory with no load balancer in it no longer stops with "Recursive loop detected in
  template". `keycensus_local_sources` and `keycensus_results_dir` set in `group_vars` now reach the part that
  runs from your computer, and an inventory with nothing to scan says so.
- `files` and `crypto-libs` sources: `skip_missing: true` leaves out paths that are not there. The playbook sets
  it for its own list of usual folders, so a server without nginx is no longer reported as partly scanned.
- `quantum-vulnerable-key-exchange`: a server whose only post-quantum option is the X25519Kyber768Draft00 draft is
  told to upgrade. The advice was to prefer the draft, which clients no longer accept.
- `deprecated-signature-hash` no longer fires on a self-signed root: nothing checks a root's own signature.
- `cbom` source: keycensus's own CBOMs read back with Go programs, each TLS library's post-quantum support and
  end of support, and the path of each certificate and key.

## 0.46.0 — 2026-12-30

Infrastructure code read before it is deployed, and one playbook for a whole estate.

- `terraform` source: Terraform and OpenTofu plans and state. It reads the JSON `terraform show -json` (or
  `tofu show -json`) writes, and `terraform.tfstate` files, and runs nothing. KMS, Key Vault, Cloud KMS and
  Vault Transit keys, certificates from the tls, acme and ACM resources, and the TLS settings of AWS load
  balancers, CloudFront, API Gateway, Azure Application Gateway, App Service, storage, SQL, Redis and Front
  Door, and Google SSL policies, graded by the same rules as live endpoints, with the setting to change in the
  remediation. ELB `-PQ-` and API Gateway `_PQ_` policies, and CloudFront, are read as hybrid post-quantum key
  exchange. Tested on a plan and state written by OpenTofu 1.11.2.
- New rule `terraform-state-private-key` (high): a private key Terraform keeps in plain text in its state
  (`tls_private_key`, `acme_certificate`, a certificate imported into ACM).
- A protocol asset's own remediation, when it has one, replaces the generic text of `tls-weak-protocol` and
  `quantum-vulnerable-key-exchange`.
- `deploy/ansible`: a playbook that scans a whole estate from your own computer, with one inventory, and
  leaves nothing installed. Linux servers: the keycensus binary is copied over SSH into a temporary folder
  (checked against SHA256SUMS), run with sudo over keys, certificates, SSH keys, the TLS library in each
  program and every local Docker image, and removed. Windows servers: keycensus is installed with pip into a
  temporary virtual environment over WinRM or OpenSSH and scans the certificate stores, files and programs.
  F5 BIG-IP, NetScaler, IPsec VPN gateways, OPC UA servers and any other source (cloud key stores,
  Kubernetes, Vault, Terraform plans) are read from your computer; appliance passwords come from Ansible
  Vault or the environment and never reach the config file. Every server is also scanned from outside, and
  a last step reads every part's CBOM back as one report. CI lints it, runs it against the runner with a
  mock BIG-IP, and runs the Windows role's steps on a Windows runner.
- A certificate with one malformed extension (some old public roots in the Windows store have one) no longer
  fails the whole source. Its other extensions are still read, and `extra.unreadable_extensions` counts the rest.

## 0.45.0 — 2026-12-29

The code collector measured on 24 open-source repositories, and local variables followed.

- Code analysis on real repositories (docs/CODE-ANALYSIS.md, "On real repositories"): 24 open-source repositories,
  four per language, pinned to a commit and split into development and held-out before labelling. 3,366 lines are
  labelled in tests/fixtures/code-real, each with its reason, and `python tests/code_accuracy_real.py` fetches the
  repositories and scores. On the held-out repositories recall is 50% (91% on the APIs the collector covers) at 91%
  precision, against 42% and 84% before. The new `code-real` CI job fails when a change moves the numbers without
  updating them, or reports a line nobody has labelled.
- The code collector follows a local variable to the values its function assigns to it
  (`String t = TRANSFORMATION; Cipher.getInstance(t)`, one value per branch of a switch, either side of a
  conditional), and a local variable given two values is no longer read as a file constant. It also reads hashes
  imported from `hashlib` and called by name in Python, curves and ML-DSA parameter sets chosen before the call
  in Go, `HashAlgorithmName.*` passed to a call and `RSA.Create(keySizeInBits: ...)` in C#, and OpenSSL's one-shot
  `SHA256()`, `SHA384()`, `SHA512()` and `SHA224()` in C.

## 0.44.0 — 2026-12-26

The web UI with roles: owners, due dates, retirements, risk exceptions with separation of duties, and the annual PCI DSS 12.3.3 review, every decision in the audit log.

- The web UI with roles (docs/WEB-UI.md), under `/ui/` in `keycensus serve` and `keycensus server run`, with a
  `ui:` block and OIDC sign-in. Pages: overview, findings (open, overdue, accepted), each asset with the
  history of every decision, unclaimed assets, risk exceptions, the annual PCI DSS 12.3.3 review, agents.
  People record owners, due dates, retirements (which open a ticket through `tickets:`), risk exceptions and
  reviews. Roles (viewer, owner, crypto team, approver) come from OIDC groups or e-mail addresses in the
  config. Nobody approves their own request; critical and high exceptions need two different approvers;
  every exception expires, at most `max_days` (365) out. API tokens only read. Every change is an event, in
  the audit log too, and the state is rebuilt from the events. The UI changes keycensus's records only.
- Findings carry `status` (open, overdue, accepted), `due` and the `exception` that accepts them once records
  exist; SARIF marks an accepted finding as a suppression with its reason and approvers; the CSV adds `owner`
  and `findings_status`; triage and tickets use an owner recorded in the UI first. Without a `ui:` block the
  outputs do not change.
- `keycensus records export` writes every record and its history as JSON.
- CI: the `web-ui` job walks the main flows in headless Chromium.
- Training: module 17 of the guide walks through the web UI with screenshots of the real pages
  (`docs/guide/make_ui_screens.py` takes them again); episode 27 shows it, and episode 28 is what's new in 0.44.0.

## 0.43.0 — 2026-12-26

Server operations: retention, the inventory at a past date, verification, backup and restore, and a measured scale limit. Fixes the server's audit log chain.

- Server operations (docs/AGENT-SERVER.md). The server keeps every accepted result, with its signatures and the
  agent's key at the time, for `retention` (90 days by default). `keycensus server inventory --at TIME` writes
  the inventory, report and CBOM as of a past date. `keycensus server verify` checks every stored result, and,
  with the audit log, that the key that signed it was one the log registered. `keycensus server backup` (while
  running) and `keycensus server restore`. A 0.42.0 state file is upgraded in place.
- Measured scale: 50 agents and 100,000 assets rebuild in 34 seconds with 2.1 GB of memory on 2 cores. The new
  `scale` CI job repeats the measurement and fails over 2 minutes or 3 GB. At that size the HTML report is too
  large for a browser; use the CBOM, `inventory.json` or the metrics.
- Fixed: the server's audit log broke its own hash chain. `result.accepted` wrote the agent's sequence number
  into the log's `seq` field (now `result_seq`), and the server and the CLI commands beside it (`agents add`,
  `revoke`) each kept their own idea of the chain's end. Writes now take a file lock and read the chain's end
  from the log's head file, and the log refuses fields named like its own. A 0.42.0 server's audit log fails
  `keycensus audit verify` from its first accepted result on: keep it as it is, and start a new file.
- The release workflow skips files PyPI already has, so re-running a release after a later job failed does not
  fail at PyPI.
- Training: episode 26, what's new in 0.43.0.

## 0.42.0 — 2026-12-26

Agents in each network zone, and a central server that merges their signed results.

- Agents and a central server (docs/AGENT-SERVER.md). `keycensus agent` runs one zone's sources and pushes
  the result out to the server over HTTPS, signed with the agent's Ed25519 and ML-DSA-65 keys; it never
  listens, and the server cannot tell it what to scan. `keycensus server run` takes results only from agents
  registered with `keycensus server agents add`, for the sources registered to each, signed for its own name
  and with a rising sequence number, then merges them with its own sources and serves the report, CBOM and
  metrics as `serve` does. A revoked or silent agent's assets stay in the inventory, not observed, and their
  findings stay open. Results queue in the agent's spool while the server is unreachable. New metric
  `keycensus_agent_last_report_timestamp_seconds`; audit events `agent.added`, `agent.revoked`,
  `agent.rekeyed`, `agent.source_removed`, `result.accepted` and `result.refused`.
- CI: the `agents` job runs a server and two agents in separate network namespaces.
- Training: episode 25, what's new in 0.42.0. The guide covers agents in module 12.

## 0.41.0 — 2026-12-26

HSM readiness: which partitions can do post-quantum cryptography today, and where each key came from.

- HSM readiness from the `pkcs11` collector. Each token is now an asset of its own, with its firmware and
  hardware versions, the PKCS#11 library and its version, and the post-quantum mechanisms it offers
  (ML-KEM, ML-DSA, SLH-DSA, HSS, XMSS, from the PKCS#11 3.2 mechanism list). New rule
  `hsm-no-pqc-mechanisms` (low): a token that offers none, with how many RSA and EC private keys it holds.
  The report shows "PQC: ..." per token; the CBOM has each token as a CycloneDX `device`.
- Each PKCS#11 key records whether it was generated on the token and has never left it (`CKA_LOCAL`,
  `CKA_NEVER_EXTRACTABLE`, `CKA_ALWAYS_SENSITIVE`).
- ML-KEM, ML-DSA and SLH-DSA keys on a PKCS#11 token are read, with the ML-KEM and ML-DSA parameter set.
- Default policy 2026.12.29.
- Training: episode 24, what's new in 0.41.0. Episode 3 covers the token asset.

## 0.40.0 — 2026-12-25

keycensus is read-only toward every system it scans: fixes are proposed for a person to make.

- keycensus is read-only toward the systems it scans. The actions after approval are removed: there is no
  `keycensus actions approve` or `run`, no approver keys, and no write credentials or deploy kits for them
  (the AWS role, the Kubernetes role and the Vault policy for actions are gone from `deploy/`). An `actions:`
  block in a config is ignored, with a warning.
- Fix proposals take their place: `keycensus proposals propose / list / show` and the MCP `propose_fix` tool
  write down the fix for a finding (turn on AWS KMS key rotation, renew a cert-manager certificate) as the
  commands a person runs with their own credentials, and the command that checks it took. A proposal shows as
  cleared once a newer scan no longer has its finding. Configure with a `proposals:` block (docs/PROPOSALS.md).
- Unchanged: Jira and ServiceNow tickets (behind `--apply`), webhook notifications and the Dependency-Track
  upload still send to your own tools. None of them touches a scanned system.

- Training: episode 23, what's new in 0.40.0. Episode 11 and the training guide cover fix proposals.

## 0.39.0 — 2026-12-25

DNP3 Secure Authentication read from recorded traffic, without sending anything to an outstation.

- DNP3 in recorded traffic: the `capture` source recognises DNP3 on any TCP port by its link frames and
  reports each outstation, with the sessions Secure Authentication v5 protected and those it did not, the
  MAC algorithm, key wrap and update key change methods seen, and aggressive mode. Nothing is sent to an
  outstation. DNP3 without Secure Authentication gets `cleartext-protocol` (medium), with the sessions that
  wrote to or operated the outstation counted; the new `dnp3-sa-weak-algorithm` (medium) reports SHA-1 MACs
  and the SHA-1 or RSA-1024 update key change methods.
- TLS on port 802 is named Modbus/TCP Security and on port 19999 DNP3 over TLS (IEC 62351-3).
- A new CI job builds cB-Sigma/dnp3 (an open-source DNP3 stack with Secure Authentication v5) at a pinned
  commit, records three outstations and a master on loopback, and reads the capture back.
- Default policy 2026.12.28: the new rule. OT.md describes what is read and what is not yet.

- Training: episode 22, what's new in 0.39.0. The training guide covers 0.39.0.

## 0.38.0 — 2026-12-25

CBOMs other tools write, read into the inventory and graded by the same policy.

- CBOMs from other tools: the new `cbom` source reads CycloneDX 1.6 and 1.7 CBOMs that scanners, build plugins
  and vendors write. Certificates, keys, protocols (with the TLS groups of 1.7 as the key exchange),
  algorithms nothing else in the CBOM uses (a code scanner's findings, with their call sites) and
  cryptography libraries join the inventory, with the file, the tool and the bom-ref on each, and are graded
  by the same policy. Key values are never kept. A CBOM keycensus wrote reads back with its own properties.
- Identity: a certificate listed without its fingerprint, as most CBOMs list them, joins the same
  certificate found by another source when the public key, subject and issuer names and both validity dates
  match, so importing a CBOM of an estate keycensus also scans does not count its certificates twice.
- CBOM output: protocols CycloneDX has no type for (OpenVPN, WireGuard, OPC UA, HTTP, FTP and the other
  plaintext protocols) are written as `type: other` with their name in `keycensus:protocol`; before, they
  were written as `tls`.
- A new CI job builds CBOMkit-theia (PQCA) at a pinned commit, has it write a CBOM of a folder of keys and
  certificates, and checks the import against the `files` source on the same folder.

- Training: episode 21, what's new in 0.38.0. The training guide covers 0.38.0.

## 0.37.0 — 2026-12-24

What recorded traffic shows beyond TLS and SSH: OpenVPN and WireGuard tunnels, and servers that carry data or
logins with no encryption.

- VPN tunnels in recorded traffic: the `capture` source recognises OpenVPN, over UDP and TCP on any port, and
  WireGuard handshakes. Each OpenVPN server is a protocol asset with the number of sessions per control
  channel protection (none, `tls-auth`, `tls-crypt`, `tls-crypt-v2`); where the TLS handshake inside is not
  encrypted it is read, so the version, cipher suite and key exchange group are recorded and the key exchange
  rules apply. Each WireGuard peer that answered a handshake is an asset with the handshake and peer counts.
- Protocols with no encryption in recorded traffic: HTTP, FTP, SMTP, Telnet, LDAP, SNMP v1/v2c and
  Modbus/TCP. The new `cleartext-protocol` (medium) reports a server seen carrying them without TLS, and
  `cleartext-credentials` (high) one that received passwords, HTTP Basic or Bearer credentials or SNMP
  community strings in the clear. Sessions that moved to TLS (STARTTLS, `AUTH TLS`, LDAP StartTLS), HTTP
  redirects to HTTPS and CRL or OCSP downloads are not counted. Only counts are kept, never what was sent.
- A new CI job records OpenVPN (no protection, `tls-crypt`, TCP), wireguard-go, an HTTP login and an SNMP
  request live between two network namespaces and reads the capture back; recordings of OpenVPN with
  `tls-auth` and `tls-crypt-v2` and of real FTP, SMTP, Telnet, LDAP and Modbus servers are in the unit tests.
- Default policy 2026.12.27: the two new rules. PCI DSS 2.2.7 and NIST SP 800-52 join the control catalogue.

- Training: episode 20, what's new in 0.37.0. The training guide covers 0.37.0.

## 0.36.0 — 2026-12-24

TLS over UDP (DTLS 1.2 and 1.3), OpenVPN configurations and their keys, and a check that IKEv2 gateways can
carry post-quantum keys and signatures.

- DTLS: a new `dtls` source probes DTLS services (TLS over UDP: VoIP and WebRTC media keys, OpenConnect and
  AnyConnect VPN fast paths, CoAP on IoT gateways, RDP over UDP) and records the version, cipher suite and key
  exchange group a current client gets, X25519MLKEM768 in DTLS 1.3 included. It answers the server's address
  check (the DTLS 1.2 HelloVerifyRequest cookie, the DTLS 1.3 HelloRetryRequest cookie) and splits its
  ClientHello into fragments that fit under any MTU. A DTLS 1.2 certificate is read from the handshake; for a
  DTLS 1.3 server, from a second offer of DTLS 1.2 alone. With `probe_legacy` it checks whether DTLS 1.0 is
  still accepted. The TLS rules apply to DTLS (`tls-weak-protocol` covers DTLS 1.0, and `tls13-not-offered`
  a DTLS 1.2 answer), and the key exchange advice says that a hybrid needs DTLS 1.3. Tested in CI against
  OpenSSL 4.1.0, the first release with DTLS 1.3, and OpenSSL 3.0.
- The `network` source probes ports marked `dtls`, and a port key may be `443/udp`, so TLS and DTLS can share
  a number.
- The `capture` source reads DTLS 1.0, 1.2 and 1.3 handshakes from recorded traffic, and DTLS entries in
  Zeek's `ssl.log`.
- OpenVPN: the `files` source reads client profiles (`*.ovpn`) and server and client configurations
  (`/etc/openvpn/*.conf`, `/etc/openvpn/server/*.conf`). Each is a protocol asset with its data channel
  ciphers, TLS groups and minimum version, compression and control channel protection; the certificates and
  key written inline become certificate and key assets, and each `tls-auth`, `tls-crypt`, `tls-crypt-v2` or
  static key a key asset recorded by digest only, inline or in a file such as `ta.key`. A classical-only
  `tls-groups` gets `quantum-vulnerable-key-exchange` with the OpenVPN setting to change, and the new
  `openvpn-weak-setting` (high) lists BF-CBC and other 64-bit ciphers, `auth MD5`, TLS 1.0 and 1.1,
  compression and static-key mode. Tested on files and keys made by OpenVPN 2.6.19.
- IKEv2: the new `ike-pq-extensions-missing` (info) reports a gateway that does not agree to
  IKE_INTERMEDIATE (RFC 9242) or IKE fragmentation (RFC 7383), which ML-KEM key shares and ML-DSA
  signatures need. The `ike` probe already asked; captures now record it too, when the client offered them.
- Default policy 2026.12.26: the two new rules.

- Training: episode 19, what's new in 0.36.0. The training guide covers 0.36.0, with DTLS and OpenVPN in
  module 8.

## 0.35.0 — 2026-12-24

Passive discovery from packet captures and Zeek logs, CPE names for the products behind each endpoint, and
NIST NCCoE's eight lab tests running in CI on Ubuntu and Windows.

- Recorded traffic: a new `capture` source reads packet captures (pcap and pcapng, gzipped too) and Zeek logs
  (`ssl.log`, `x509.log`, `ssh.log`, `quic.log`, in TSV or JSON) and reports what clients and servers actually
  negotiated, without sending a packet. From a capture it reassembles each connection far enough to read the
  TLS ClientHello and ServerHello (HelloRetryRequests too), the TLS 1.2 certificate chain and key exchange,
  both SSH KEXINIT messages, IKEv2 IKE_SA_INIT on UDP 500 and 4500, and the QUIC Initial packets of HTTP/3,
  whose keys are public. Each server is a `protocol` asset with counts of sessions, clients, versions, cipher
  suites and groups, and how many clients offered a post-quantum group the server turned down; certificates
  seen become `certificate` assets with the endpoints that served them. The existing TLS, SSH, IKE and QUIC
  rules apply, and the key exchange finding says whether the server or the clients need to change. Client
  addresses are counted, not stored. Tested in CI on traffic recorded with tcpdump from OpenSSL, OpenSSH and
  aioquic, and on the logs Zeek 9.0 writes of it. The source runs offline.
- CPE 2.3 names for the products the scan identified, as NCCoE SP 1800-38B lists them for network
  discovery: from SSH banners (the `ssh`, `network` and `capture` sources), HTTP `Server` headers (new
  `probe_http` option on `tls` and `network`: one `HEAD /`, off by default), the F5 BIG-IP version
  (`sys/version`, optional) and the NetScaler firmware (`nsversion`, optional), and OPC UA product URIs.
  Vendor and product names follow NVD; an unknown product gets none. Each asset carries `extra.cpe` and
  `extra.cpe_evidence`; in the CBOM a protocol component's `cpe` is set, and keys and certificates on a load
  balancer get `keycensus:platformCpe` properties.
- The NCCoE SP 1800-38B lab tests: its eight functional tests (Appendix C) run in CI on Ubuntu and on a new
  Windows job, from TLS 1.2 and SSH traffic replay to keystores made by OpenSSL, keytool, ssh-keygen and gpg,
  the TLS libraries host programs ship, and a Java dataset scanned in a pull request through the gate.
  Results in QUALIFICATION.md. Running them found, and this release fixes:
  - the `files` source read finite-field DH keys as `unknown`; they are `DH` with their size, and X448 keys
    are quantum-vulnerable like X25519;
  - OpenSSH keys named anything but `id_rsa`, `id_ecdsa` and the other standard names were not read; the
    default patterns now take `id_*`, and `*.p8` and `*.pk8` PKCS#8 files;
  - the `code` source did not report `KeyFactory.getInstance` in Java.
- `ssh-weak-algorithm` covers every key exchange method RFC 9142 says not to use: `rsa1024-sha1`,
  `ecmqv-sha2` and the SHA-1 GSS-API methods, besides the SHA-1 Diffie-Hellman ones.
- Windows: every file keycensus reads or writes is UTF-8. It used the system's code page before, so on Windows
  `scan --baseline` failed writing `diff.md` and `review.md` (their arrows and dashes are not in cp1252), and a
  config, policy pack or export with non-ASCII text could fail to load. A test now checks every text read and
  write in the package; the NCCoE Windows job found it.
- `tls-no-forward-secrecy` and `tls-weak-cipher` read IANA cipher suite names (`TLS_RSA_WITH_...`,
  `TLS_RSA_WITH_DES_CBC_SHA`) as well as OpenSSL's, as captures and Zeek report them.
- `--offline` accepts the `dependencies` source, which reads only files.
- The `dependencies` source counted a path that does not exist as a gap but then dropped it from the files
  expected; coverage now shows it.

- Training: episode 18, what's new in 0.35.0; episodes 1, 2, 5, 6 and 11 refreshed for the new source and
  the changed docs. The training guide covers 0.35.0, with the `capture` source and CPE names in module 8.

## 0.34.0 — 2026-12-23

The cryptography packages each application pulls in, OpenPGP key files on disk, and SARIF in the common
output format NIST's NCCoE proposes for discovery tools.

- Cryptography packages in dependencies: a new `dependencies` source reads lockfiles (npm, Yarn, pnpm, Poetry,
  uv, Pipfile, requirements, Gradle, POM, go.mod, NuGet, Cargo) and CycloneDX SBOMs and matches them against a
  list of cryptography packages (`keycensus/data/crypto-packages.yml`): JWT and JOSE libraries, Bouncy Castle,
  pyca/cryptography, node-forge, `golang.org/x/crypto`, SSH libraries and the post-quantum libraries. Each match
  is a `library` asset with the algorithms the package brings and whether the version in use has ML-KEM or
  ML-DSA, linked to its project. New rules: `crypto-dependency-unmaintained` (medium),
  `crypto-dependency-pq-upgrade` and `crypto-dependency-quantum-vulnerable` (info). In CI,
  `--fail-on-new-rule 'crypto-dependency-*'` stops a merge request that adds one. Default policy 2026.12.25.
- OpenPGP key files on disk: the `files` source reads armored and binary exports (`*.asc`, `*.gpg`, `*.pgp`),
  keyrings (`pubring.gpg`, `secring.gpg`, `trustedkeys.gpg`) and GnuPG keyboxes (`pubring.kbx`). Each primary key
  and subkey is a key asset with its algorithm, size or curve, fingerprint, user IDs, usage flags, expiry and
  revocation, read from the key's own signatures. For an exported secret key only the S2K usage octet is read:
  one with no passphrase is `in_clear`, so the private key file rules apply. This was the one keystore format in
  NCCoE SP 1800-38B's tests C.3 and C.4 that keycensus did not read.
- SARIF follows the common output format NIST's NCCoE proposes for cryptographic discovery tools (SP 1800-38B,
  preliminary draft, Tables 7 to 10): the tool's `downloadUri`; each rule's `fullDescription` (from the rule
  table in POLICY.md, copied into `keycensus/data/rule-descriptions.json` and checked by a test), its
  `messageStrings` and `helpUri`; and each result's `message.id` and `message.arguments`: the algorithm by its
  OID name, a unique identifier for the asset, and the finding. `message.text` is unchanged.
- Findings on what the `code` source finds also cite NIST SSDF (SP 800-218) tasks PW.7.2 and RV.1.2, as SP
  1800-38B maps code discovery; `git-signature-weak-hash` cites PS.1.1. The SSDF tasks are in the controls
  catalogue, with `git-commits-unsigned`'s PS.1.1, which was missing from it.
- POLICY.md's rule table now lists `unlinked-asset` and `key-not-used`.
- Docs: COMPLIANCE.md maps SP 1800-38B's three discovery areas to the sources; PQC-TIMELINE.md lists the other
  prioritisation methods it surveys; SARIF.md describes the profile. ROADMAP: traffic captures, OpenPGP key
  files on disk, the NCCoE lab tests as a qualification set, CPE 2.3 names, and watching for the proposed CWE
  and the final guide.
- Training: episode 17, what's new in 0.34.0. The training guide covers 0.34.0, with the `dependencies`
  source and OpenPGP files in module 8 and the NCCoE profile in module 11.

## 0.33.0 — 2026-12-23

How each repository signs its commits and tags, and with which keys.

- Commit and tag signatures: a new `git` source reads local clones and mirrors and reports how each repository
  signs its history: OpenPGP (key algorithm, size and hash from the signature packet), SSH (the whole key,
  including the hybrid `ssh-mldsa44-ed25519`) or X.509 (gitsign and smimesign certificates). Each repository gets
  counts by format and algorithm, month by month, so a move from RSA to ML-DSA shows; each signing key is an
  asset with the repositories, commits and tags it signed. Keys in SSH allowed-signers files are listed too. New
  rules: `git-signature-weak-hash` (medium, SHA-1 or MD5 signatures) and `git-commits-unsigned` (info). Read
  only, no network. Default policy 2026.12.24.
- The GnuPG tests keep their keyring under /tmp, so they run on macOS, where pytest's temporary folders are too
  long for gpg-agent's socket.
- Training: episode 16, what's new in 0.33.0; episodes 1, 2 and 8 refreshed for the new source and rules. The
  training guide covers 0.33.0, with the `git` source in module 8.

## 0.32.0 — 2026-12-23

HTTP/3 over QUIC and WireGuard tunnels, and a demo with a plant controller, a half-migrated website and a VPN
tunnel.

- HTTP/3 and QUIC: `probe_quic: true` on a `tls` source also reads the key exchange HTTP/3 clients get. keycensus
  sends a QUIC version 1 Initial with the same browser-like ClientHello, decrypts the server's Initial packets
  (whose keys come from the connection ID, RFC 9001) and records the group and cipher suite as a QUIC
  protocol asset next to the TCP one, following a Retry if the server sends one. A new rule,
  `quic-key-exchange-differs` (medium), flags a host where HTTP/3 and TCP disagree on post-quantum key
  exchange, typically a migrated TLS configuration with HTTP/3 left classical. Tested against aioquic.
  Default policy 2026.12.23.
- WireGuard: the `files` source reads `wg*.conf` and `wireguard/*.conf`. Each tunnel is a protocol asset with
  its peers (public key, endpoint, allowed IPs, whether it has a preshared key), and the interface's private
  key is a key asset with the usual file checks. Every tunnel gets `quantum-vulnerable-key-exchange`, with
  advice on preshared keys and Rosenpass. No private or preshared key is kept. The interface key gets only the
  file checks (who can read it, home directory, git working tree): the tunnel carries the quantum finding.
- Demo: two new services. `plant` is a pretend filling-line controller, an OPC UA server that still offers no
  security and the deprecated Basic256 next to Basic256Sha256. `web` is a website whose TLS on TCP negotiates
  X25519MLKEM768 while HTTP/3 on the same UDP port is still x25519. The demo files now include a site-to-site
  WireGuard tunnel with one peer missing its preshared key. The demo scan finds 49 assets from 7 sources.
- Training: episode 15, what's new in 0.32.0; episodes 1, 2, 5 and 8 refreshed for the new demo and rules. The
  training guide covers 0.32.0: WireGuard and `probe_quic` in module 8 and the new demo scan in module 2.

## 0.31.0 — 2026-12-23

Developer and deploy keys on GitHub and GitLab, a GitLab security report for merge requests, and a guide to
plant networks and OPC UA.

- Releases no longer wait for the macOS binary: PyPI publishes once the wheel and the Linux binary are built,
  and the GitHub release goes out without the macOS binary and the Homebrew formula when GitHub's macOS arm64
  runners are unavailable; rerunning the failed job adds both.
- Developer and deploy keys: new `github` and `gitlab` sources list members' SSH keys, SSH signing keys and GPG
  keys, and repositories' or projects' deploy keys, read with the same code as SSH key files (the hybrid and
  experimental post-quantum SSH formats included) and an OpenPGP key packet reader, with each key's usage,
  expiry and last use. An administrator's GitLab token also reads the SSH key restrictions; a new rule,
  `ssh-key-policy-weak` (medium), flags an instance that still lets users add DSA or short RSA keys. Default
  policy 2026.12.10.
- GitLab security report: `-f gitlab-sast` writes `gl-sast-report.json` (GitLab security report schema 15.0.7),
  so code findings show in the merge request security widget and the vulnerability report, as SARIF does on
  GitHub: one vulnerability per call site outside tests, and key or certificate files in the repository, each
  with the KeyCensus rule, a CWE where one fits and a stable id. The GitLab CI job in docs/CI.md uses it.
- Plant networks: a new page, docs/OT.md, for IT security, PKI and post-quantum teams asked to bring a plant
  into the inventory. It explains OT in IT terms, how OPC UA protects its traffic, the four messages KeyCensus
  sends to a server and why they do not disturb the process, what each finding means on a plant floor, how to
  scan a plant safely, and where post-quantum migration stands for OT.
- Training: episode 13, a topic episode on plant networks, OT and OPC UA, drawn from docs/OT.md, and episode 14,
  what's new in 0.31.0. The downloadable videos in videos_training/output are current again.
- The training guide (docs/KeyCensus-training-guide.pdf) covers 0.31.0: the github and gitlab sources and a
  pointer to docs/OT.md in module 8, the GitLab security report in modules 4 and 11, and the new commands in
  the cheat sheet. Its source is now in the repository (`docs/guide/guide.md`), and `make training-guide`
  builds it.
- The certificate transparency tests use example.com and generated certificates instead of a real domain.
## 0.30.0 — 2026-12-22

Whether swapping an application's algorithms is a code or a configuration change, a CNSA 2.0 policy pack, OPC UA
servers on plant networks, and a quantum gate for merge requests.

- A quantum gate for merge requests: `--fail-on-new-rule RULE` on `scan --baseline` and `diff` exits 3 when the
  change adds a finding of that rule (an id or a pattern such as `quantum-*`), whatever its severity, and
  `--fail-on-quantum-increase` exits 3 when there are more quantum-vulnerable crypto calls in code, outside
  tests, than in the baseline. A rule that matches nothing is refused. With a baseline every scan also writes
  `review.md`, a summary to post on the pull or merge request, and `diff -f review` writes it from two
  inventories. docs/CI.md has GitHub Actions and GitLab CI jobs that take the baseline from the main branch.
- OPC UA servers: a new `opcua` source, and `opcua` ports in the `network` collector, read what each server
  accepts through GetEndpoints on a channel with no security, without creating a session, signing in or
  reading a node: every security policy and mode, the user sign-in types and how they are protected, and
  the application instance certificate (as a certificate asset). New rules `opcua-no-security`,
  `opcua-deprecated-policy` (Basic128Rsa15, Basic256) and `opcua-cleartext-sign-in`, all high, mapped to
  IEC 62443-3-3 and NIST SP 800-82; the key agreement (RSA-OAEP or ECDH) gets
  `quantum-vulnerable-key-exchange`, and under the `cnsa` pack ECC_nistP384 counts as CNSA 1.0. Tested in CI
  against the asyncua server; `asyncua` joins the `test` extra. Default policy 2026.12.9.
- A CNSA 2.0 policy pack: `--policy cnsa` turns on the new `cnsa-not-compliant` rule (off in `default`),
  which grades keys, certificates, TLS, SSH and IKEv2 endpoints and algorithms in code against the NSA's
  CNSA 2.0 suite (ML-KEM-1024, ML-DSA-87, LMS, XMSS, AES-256, SHA-384/512) and the CNSA 1.0 floor (RSA 3072,
  P-384). Algorithms in neither suite are medium, CNSA 1.0 low, and both high after the year by which the
  system's kind (signing, web, networking, os, niche, custom) must use CNSA 2.0 exclusively. Sources declare
  their kind with `tags: {cnsa_category: ...}`, applications with `risk: {cnsa_category: ...}`. Default policy
  2026.12.8.
- Crypto-agility per application: each call the `code` collector reads records where its algorithm comes
  from: written at the call, a constant, configuration read at run time (environment variables,
  configuration files, Spring `@Value` and `Environment`, .NET `IConfiguration` and `IOptions`, Django
  settings, `config` packages, OpenSSL `NCONF`), or not known. `keycensus pqc-plan`, the MCP `pqc_plan` tool
  and the report's migration order add them up per application into a verdict: whether swapping its
  algorithms is a code change or a configuration change. Unresolved calls now include ones whose argument
  is a call, such as `hashlib.new(os.getenv("ALG"))`. The labelled corpus gains configuration cases in five
  languages; docs/CODE-ANALYSIS.md has the table.

## 0.29.0 — 2026-12-22

Fixes made only after a person approves them, code analysis that tells code from strings and follows
constants and wrappers, IPsec / IKEv2 VPN gateways, hybrid post-quantum SSH keys, the P-256 CA distrust in
Windows, Edge, Firefox and Apple as well as Chrome, and a TLS 1.3 check.

- New `ike` source for IPsec / IKEv2 VPN gateways (UDP 500 or 4500), and `ike` ports in the `network`
  collector (not in its default ports). From IKE_SA_INIT, before any authentication, it records the
  encryption, PRF, integrity and Diffie-Hellman group a gateway picks, and whether it adds ML-KEM as an
  additional key exchange (RFC 9370), which makes the IKE SA hybrid (`curve25519+ml-kem-768`). Three more
  offers find weak DH groups, ciphers and hashes: new rule `ike-weak-algorithm` (high). The CBOM marks these
  protocols `ike`. Tested against strongSwan 6.0.4. Default policy 2026.12.7.

- The P-256 CA distrust now covers every client that announced it, not only Chrome: Windows removes P-256
  roots of the Microsoft Trusted Root Program on 2027-02-23; Chrome, Edge (and WebView2 apps), Firefox and
  Apple (every trust purpose) stop trusting P-256 CA keys on 2027-03-15. `chrome-p256-ca` (same id) names
  each client that rejects the chain and its date, each only where its own root program trusts the CA, turns
  critical on the earliest of those dates, and `triage` dates the fix by it. The P-256 CA list now records
  which of the Chrome, Microsoft, Mozilla and Apple programs trusts each CA; rebuild it with
  `packaging/chrome/update_p256_cas.py` (a list built before this release still works, for Chrome only, and
  findings say so). New `p256-private-root` (info) for a private P-256 root in a Windows root store, and
  `tls13-not-offered` (info) for a TLS endpoint whose best version is TLS 1.2, which rules out hybrid ML-KEM.
  Default policy 2026.12.6; nist-pqc 2026.12.0, which also carries `quantum-vulnerable-host-key`.

- Hybrid post-quantum SSH keys: `ssh-mldsa44-ed25519` (OpenSSH 10.6) keys and certificates are read from
  private key files, `.pub`, `authorized_keys` and `known_hosts`, as ML-DSA-44 with an Ed25519 half
  (`ML-DSA-44+Ed25519`, `keycensus:composite` in the CBOM), and graded `hybrid` rather than
  quantum-vulnerable. The `ssh` and `network` probes record the hybrid host key algorithms a server offers
  (`extra.host_key`). New rules: `quantum-vulnerable-host-key` (low; graded up in `nist-pqc` on the NIST IR
  8547 dates) for an SSH server with no post-quantum host key, and `ssh-experimental-pq-key` (medium) for a
  key, certificate or host key in the experimental `@openssh.com` format of OpenSSH 10.4 and 10.5, which
  10.6 and GitLab reject. Every SSH server scanned today gets `quantum-vulnerable-host-key`, so expect it in
  the first diff after upgrading. `id_mldsa44_ed25519` joins the `files` collector's default patterns.

- Actions after approval (docs/ACTIONS.md): `keycensus actions propose | list | show | approve | run |
  approver-keygen`. Two actions to start: `aws-kms-enable-rotation` for `rotation-disabled` keys, and
  `cert-manager-renew` for certificates that are expired or expiring. keycensus picks the action and the target
  from the finding's structured fields; a person approves each request with an Ed25519 key listed in
  `actions.approvers`, signing its digest; `run` checks the switch, the allow-list, the scope, the signature,
  expiry and that the request has not run (in the queue and in the audit log), reads the live state again,
  makes one call with short-lived credentials from Vault's AWS or Kubernetes secrets engine (or the
  workload's own identity), reads it back and revokes the lease. Off unless `actions.enabled: true`.
  `keycensus mcp --allow-proposals CONFIG` adds a `propose_action` tool; no tool approves or runs. Least-
  privilege kits: deploy/aws/keycensus-actions-role.yaml, deploy/kubernetes/keycensus-actions.yaml,
  deploy/vault/keycensus-actions.hcl and keycensus-actions.sh.

- Code analysis that tells code from strings and comments: the `code` collector no longer reports crypto
  API names inside string literals, docstrings or comments (`log("use hashlib.sha256( not hashlib.md5(")`),
  and still reads the code inside Python f-strings and JavaScript template literals. It follows string and
  integer constants (in the same file, `Class.NAME`, `module.NAME`, `package.NAME`, and imported names) and
  one level of wrapper functions (with positional, keyword and default arguments), so
  `Cipher.getInstance(TRANSFORMATION)` and `cipherFor("DES/ECB/PKCS5Padding")` are found. Each call site has a
  confidence (`high` at the call, `medium` through a constant or wrapper) in the inventory and the CBOM.
  Calls whose algorithm stays a variable are listed in the source's coverage as `unresolved`, in a new report
  section, in `doctor` and in the MCP `coverage` tool. New patterns: C# `HashAlgorithm.Create` and
  `SymmetricAlgorithm.Create`, OpenSSL `EVP_get_digestbyname`, `EVP_get_cipherbyname`, `EVP_MD_fetch` and
  `EVP_CIPHER_fetch`, pycryptodome hash `.new`. Patterns now match across line breaks inside a call, so a
  mode on the next line is read. On a labelled corpus in six languages precision went from 37% to 100% and
  recall from 30% to 89%; docs/CODE-ANALYSIS.md has the table, how it is measured and what it still misses.
  A scan takes about twice as long on Python code, where Python's own parser is used.
- Training: a report screen now depends on the part of the report template it shows, not the whole file, so
  adding a section no longer flags every report screen. Episode 6 explains how code is read and shows the new
  report section; the sample payments repository has a call whose hash comes from configuration.

## 0.28.0 — 2026-12-18

Crypto libraries in programs and images, the macOS Keychain and Windows certificate stores, tickets and the
GRC export, the risk-based migration plan, who can fix each finding, and training videos.

- Training videos in the repository: `training/` has the eleven episodes' narration, the scenarios they show
  (run in the demo containers by `make training-estate`), the screen capture (`make training-capture`) and the
  ElevenLabs build (`make training-video`, which skips unchanged episodes). A drift check in the test suite
  names the episode and segment whenever a documentation section, a command's output or the report template
  that a video shows changes; `python training/drift.py --accept` records a reviewed change. Narration no
  longer repeats counts the screens show, and each video's description names the version it was recorded with.

- Report: the severity tiles at a glance count the findings that are yours to fix, like the executive summary,
  and show "+N for others to fix" under each; before, a scan whose only critical findings were a vendor's
  said "nothing needs fixing" above a red critical tile. Libraries show "PQ TLS: default / supported /
  build-dependent / no / unknown" in the quantum column and "past end of support" as their state.
- Certificate expiry titles read "expires in 1 day" and "in less than a day" (was "1 days", "0 days").
- `--offline` accepts `crypto-libs` (files and saved image archives), `keychain` and `windows-certstore`.
- Docs: POLICY.md's fix owner table matches the keychain and Windows store rules; the README no longer says
  credentials are never in the config file (an inline value is allowed as a last resort).

- Certificates with a serial number of zero or below (RFC 5280 disallows them; a few old Apple roots have
  one) no longer fill the scan output with cryptography warnings; the asset records `extra.serial_not_positive`.

- `crypto-libs` collector: the OpenSSL, LibreSSL, BoringSSL, GnuTLS, NSS, wolfSSL, Mbed TLS and Go crypto/tls
  versions that programs, folders and container images (`docker image save` tars, OCI layouts, or images
  through the docker CLI) carry, read from the libraries' own strings. Each is a `library` asset with its
  post-quantum hybrid support and, for OpenSSL, end of upstream support; the CBOM lists them as CycloneDX
  library components. New rules `crypto-library-end-of-support`, `crypto-library-no-pq-hybrid` and
  `crypto-library-pq-not-default` (policy pack 2026.12.5). Libraries the OS packages installed are the OS
  vendor's to fix.

- `keychain` collector: certificates in the macOS system, system roots and login keychains, and a key asset
  for each certificate with a private key. `windows-certstore` collector: the Windows certificate stores, with
  each private key's provider (TPM, smart card, HSM or software) and export policy; `from_file:` reads the
  output of deploy/windows/certstore.ps1 run on another host. CA certificates an admin, MDM or Group Policy
  added to the system stores are yours to fix; public CA and OS vendor roots there stay the OS vendor's.

- Docs: the README has a post-quantum migration order section, a writes row in the security model and a
  remediation evidence row in the compliance table; COMPLIANCE.md gains "Tracking the work"; QUALIFICATION.md
  lists how triage, fix owner, PCI scope, CMDB, migration order, tickets and the exports are tested; TRIAGE,
  PCI-SCOPE and SECRETS point to tickets. The demo's payments-api declares a `risk:` block.

- `keycensus tickets sync`: one Jira issue or ServiceNow record per finding, found again by a fingerprint
  label or correlation id so there are never two, and closed only when the finding is gone from a complete
  scan (held after a partial one). A dry run unless `--apply`; every create and close goes in the audit log.
  The ticket text is the triage plan. `keycensus tickets export`: every open finding as CSV or as an OSCAL
  1.1.2 plan of action and milestones with stable UUIDs. See docs/TICKETS.md.

- `keycensus pqc-plan`: the post-quantum migration order per application. Mosca's inequality (X years the
  data must stay confidential + Y years to migrate, against Z years to a quantum computer, default the end of
  2035) with data classification, exposure, post-quantum support, owner and effort; each application gets a
  priority, the reasons, and the list of values that were assumed rather than declared. Applications take a
  `risk:` block (checked for typos), and the CMDB's `data_classification` fills the classification. In the
  report and in the MCP `pqc_plan` tool (`by: application`). See docs/PQC-TIMELINE.md.

- Who can fix it: each finding has `fix_owner` (`you`, `public-ca`, `os-vendor` or `product-vendor`) and
  `fix_owner_why`. OS trust stores, CA bundles shipped in products (JDK cacerts, certifi), public CAs' own
  certificates and AWS-managed keys are someone else's; anything not recognised stays yours. The report lists
  yours first and the rest apart, the executive summary counts only yours as problems to fix now, triage plans
  only yours unless `--everyone`, and the MCP `list_findings` tool filters on it. See docs/POLICY.md.

## 0.27.0 — 2026-12-17

AI agent access, triage, PCI DSS scope and owners from the CMDB.

- Owners from the CMDB: `cmdb: {file: ...}` reads a ServiceNow export (CSV or JSON, display values
  included) as applications with owners and links assets to them by hostname (endpoints, certificate SANs
  and CN), cloud account (in ARNs and resource ids) or tag. An asset two rows claim is ambiguous and never
  picked; the report's "Owners from the CMDB" section counts matched, ambiguous and unmatched assets and lists
  the last two. Also in inventory.json (`cmdb`), the scan summary and `keycensus link`.
- The report has a link helper: for any key or certificate no application claims, type an application and an
  owner and copy the `applications:` entry it writes. The page only writes text.

- PCI DSS scope. Tag what carries PAN with `pci_scope: true` on a source or an application, or
  `pci_scope_endpoints` patterns on a source, and `pci_scope: false` for what you reviewed and left out. The
  report gets a "PCI DSS scope" section with the 4.2.1.1 table (keys and certificates: purpose, where, the
  applications that use them, expiry) and the 12.3.3 table (endpoints and algorithms in use: protocol version,
  cipher suites, key exchange, older versions accepted). Endpoints nobody tagged are counted and named, and
  the section says the scope is not complete until each is tagged. Also in inventory.json (`pci_scope`), the
  scan summary and the MCP `summary` tool. See docs/PCI-SCOPE.md.

- `keycensus triage`: a remediation plan and a draft ticket for each asset that needs work, or for one asset
  (`--asset`). A plan has the priority, the due date and why, the owner (from linked applications, then
  CODEOWNERS), the blast radius (applications, authorised consumers, audit-log callers, other copies, related
  assets, code locations), the same problem on other assets, the steps, and what a complete scan must show for
  it to be done. Built from inventory.json alone, with no model and no network, so the same scan always gives
  the same plans. Markdown or JSON. See docs/TRIAGE.md.
- `keycensus mcp` has a ninth tool, `triage`, with the same plans for an agent. Read-only: it drafts and never
  files or changes anything.
- The `code` collector reads CODEOWNERS and records the owners of each finding's files in `extra.codeowners`.

- `keycensus:ignore` takes a reason: the text after the marker (`# keycensus:ignore cache key, not security`).
  Every skipped line is kept in the source's coverage as `ignored` (file, line, reason, what was skipped) and
  listed in the report under "Ignored lines". A new rule, `ignore-without-reason`, off by default, makes the
  reason mandatory: with it on, a marker with no reason skips nothing and the line gets a finding.
- The `tls` collector no longer reports TLS 1.0 and 1.1 as "not accepted" when the scanning host's OpenSSL
  will not offer them. It checks first, lists them in `extra.versions_not_tested`, and a new info rule,
  `tls-versions-not-tested`, says so in the report.
- Certificate Transparency: with no Cert Spotter API key, the first HTTP 429 ends the source at once instead
  of retrying for minutes; the error and `keycensus doctor` both name `api_key_env`.
- Default policy pack 2026.12.4: adds `tls-versions-not-tested` (info) and `ignore-without-reason` (off).

- The README is reorganized for people evaluating keycensus for an organization: a contents list, why it
  exists, an at-a-glance table, the demo, deployment modes, supported sources with their test stage, CI exit
  codes, the security model, compliance evidence, and the documentation grouped by audience. The long
  configuration example and the demo details fold away.
- Ed25519, Ed448, DSA, ML-DSA and SLH-DSA keys are never counted as key-establishment keys. A Vault transit
  Ed25519 key was listed under the 2030 post-quantum key-establishment date, counted as harvest-now-decrypt-later
  and flagged `quantum-vulnerable-encryption`, because Vault reports `supports_derivation` for it and the collector
  turned that into a "derive" purpose. Vault's derivation is per-context derived keys, not key agreement: the
  collector now records it as `extra.context_derivation` instead, and these algorithms fall due at the 2031
  signatures date whatever purposes a source reports. In the demo the 2030 row goes from 7 assets to 6.
- `keycensus mcp`: the inventory as read-only tools for an AI agent, over the Model Context Protocol. Any MCP
  client (a desktop assistant, a coding agent, an agent framework) can ask for a summary, search keys and certificates, open one asset
  with its findings and the other places it was found, list findings, explain a rule, see what the scan could
  not reach, list what must move before each post-quantum date, and see what changed since the last scan. No
  tool can scan, connect to a source or change anything. Text from scanned systems is marked untrusted,
  stripped of control characters and cut to 300 characters. `--redact-paths` hides file paths and
  `--audit-log` records every tool call in a hash-chained log. No new dependency; the tests run a session
  through the official MCP Python SDK. See docs/MCP.md.
- `pqc_plan` in `keycensus mcp` gives each endpoint's `key_exchange`, since an endpoint falls due for its key
  exchange and its `display_algorithm` says nothing about it.
- README and docs/MCP.md have a diagram of an agent using `keycensus mcp` (docs/img/ai-agent-mcp.png), built by
  `packaging/readme/make_images.py` from a real tool call against the sample estate. The 3D map has the MCP
  output and the Atalla, F5 BIG-IP and NetScaler sources (19 kinds of source).
- `python -m keycensus.cli keygen`, `verify` and `mcp` work: `cli.py` ran the command line before those
  commands were defined, so started that way they were missing. The `keycensus` command was not affected.
- The executive summary is in plain words: what to fix now, what to plan, what is already done and what was
  not checked. It used to open with the share of quantum-vulnerable keys as a large red percentage, so a site
  with nothing wrong looked like an emergency. Red now means critical or high findings only, and a scan that
  failed or found nothing says so and never reads as an all-clear. The percentage, the dates table and the
  sources moved to "Post-quantum readiness". The same lines are printed by `keycensus scan` and are in
  `inventory.json` as `executive.brief`.
- `cert-long-validity` uses the CA/B Forum limit for the date a certificate was issued: 398 days, 200 from
  2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15. It used 398 for all of them. `max_validity_days`
  takes these dated steps or, as before, one number. Private CAs that issue one-year certificates will see
  new info findings; set one number if that is your policy. Default policy pack 2026.12.3.
- The executive summary counts CA certificates apart from your own keys and certificates. One TLS endpoint
  used to read "3 of 3 quantum-vulnerable" when two of the three were the public CA's. The milestone rows still
  include CA certificates and say how many. In `inventory.json`, `executive.keys_and_certificates`,
  `quantum_vulnerable`, the percentage and `vulnerable_by_use` no longer include them; `ca_certificates`,
  `quantum_vulnerable_ca_certificates` and a per-milestone `ca_certificates` are new. The
  `keycensus_quantum_vulnerable_ratio` metric follows the percentage.
- 3DES, DES, RC4, RC2, Blowfish, IDEA and CAST5 have their own class, `classically-weak`. They were labelled
  `quantum-vulnerable`, so a 3DES key was counted in the post-quantum share and in the 2030 and 2035 rows of
  the executive summary. They are broken or disallowed today and stay in the "now" row. Findings and
  severities do not change. The value changes in the CSV `quantum_class` column, the CBOM
  `keycensus:quantumClass` property and the `quantum_class` metric label; update queries that relied on it.
- PCI DSS 4.2.1.1 (inventory of trusted keys and certificates for PAN in transit) is in the control
  catalogue and docs/COMPLIANCE.md, and `ct-unexpected-issuer` cites it.
- README: ten of nineteen collectors record who uses a key (it still said seven of sixteen).

- The Grafana dashboard is rebuilt. The two tables asked Prometheus for one frame per series and showed
  only the first; they now list every certificate and key, sorted, with colored cells for days to expiry
  and days since rotation. The default range is the last 24 hours, so a new install's data is not a
  sliver at the edge of 7 days. New panels for metrics keycensus already exported: findings by source
  and rule, the PQC dates and what must move before each, per-source status and coverage gaps, changes
  per rescan by urgency, time since the last scan, linked applications, observed use, policy review and
  failed scans. A `source` variable filters every panel. A test checks the JSON matches its generator,
  every queried metric is exported, every table asks for the table format and no panels overlap.

- A payment HSM row on the dashboard: units, units off the fleet MFK or the ceremony record, pending MFKs,
  failed self tests, stored keys that do not reconcile, a table per unit (serial, software, MFK and pending
  MFK check digits, agreement with the fleet and the record, self test), stored keys by usage, and the keys
  that fail per unit. New metrics `keycensus_hsm_*` (docs/ALERTING.md) and five alerts in a
  `keycensus-payment-hsm` group.
- `atalla`: a unit is off the fleet MFK when its MFK is not the one most units hold. Before, every unit of a
  split fleet was flagged, so one bad unit out of three raised three critical findings; now it raises one.
  With no majority (one against one) both are still flagged.

## 0.26.0 — 2026-12-15

**Utimaco Atalla payment HSMs.**

- New source `atalla`: a fleet of Atalla units over the host port, read-only (`9A ID`, `9A KEY`,
  `9A CRYPTO`, `7E`), plain or TLS with a client certificate. Each unit's MFK, and a loaded pending MFK,
  is a hardware-backed key asset with its check digits, product, software and serial. With TLS, the host
  port's certificate is reported. A unit that does not answer is a coverage gap.
- `key_inventory`: the AKBs from the key database (the atalla-hsm-toolkit's format) become key assets
  with their usage, check digits, owner and partner, and with `reconcile: true` each one is checked on
  every unit.
- New rules: `hsm-mfk-mismatch` (critical), `hsm-pending-mfk` (medium), `hsm-self-test-failed` (critical),
  `working-key-not-reconciled` (high). Default policy pack 2026.12.2.
- CI runs the collector against the atalla-hsm-toolkit's mock HSM, pinned to one commit: a healthy
  fleet, a unit restored on the wrong MFK, and a pending MFK.
- `deploy/atalla/README.md` lists the commands for the HSM security policy. `doctor` and `init` know the
  new source.

## 0.25.0 — 2026-12-15

**F5 BIG-IP and NetScaler load balancers.**

- New source `f5-bigip`: every certificate and key in every partition over iControl REST (GET only, an
  Auditor user). Keys in the appliance's FIPS HSM or a network HSM are hardware-backed. Each certificate and
  key lists the virtual servers that serve it in `used_by` (type `virtual-server`, with the SSL profile and
  the destination), from the client and server SSL profiles and the virtual servers. The certificate
  fingerprint joins the same certificate seen by `tls` on the virtual server's address or in a file.
- New source `netscaler`: every certificate-key pair over NITRO (GET only, the read-only command policy).
  FIPS and external HSM keys are hardware-backed, encrypted key files are marked, and the bound SSL virtual
  servers are in `used_by`. With `read_certificates: true` each certificate file is parsed in full, and the
  pair's private key is matched to copies of it elsewhere (`private-key-copied`).
- `deploy/f5/README.md` and `deploy/netscaler/README.md`: the read-only accounts, and what each read needs.
  `keycensus doctor` names the role or command policy when a read is refused, and `keycensus init` asks
  for both.
- Both are refused by `scan --offline`: they talk to an appliance.

## 0.24.0 — 2026-12-15

**Private key exposure, offline scans, path redaction and post-quantum scan signatures.**

- New rule `private-key-copied` (medium, PCI DSS 3.6.1.4): one private key in more than one place, matched by
  public key across files, keystores, secrets, code and HSMs. Every copy gets a finding naming the others; a
  copy outside an HSM that also holds the key says so.
- New rule `private-key-world-readable` (high, PCI DSS 3.6.1.3): a private key file every account on the host
  can read, checking the file and every directory above it.
- New rule `private-key-no-passphrase` (medium, PCI DSS 3.6.1.2): a private key with no passphrase in a home
  directory or a git working tree, or an SSH user key with none, which any program running as that user can
  use, AI coding agents included. Server keys in system folders are left out.
- The `pem` / `files` collector records `file_mode`, `readable_by_others`, `under_home`, `git_worktree` and
  `in_clear` for each private key file.
- `keycensus scan --offline`: only local sources, no secret-store references, no timestamp authority; while
  it runs, IP connections and DNS lookups are refused. A new CI job runs it in an empty network namespace
  under strace and finds no IP traffic, with a negative control. See docs/OFFLINE.md.
- `--redact-paths` replaces file paths in every output with stable `path:<hash>` surrogates (an HMAC with
  `KEYCENSUS_REDACT_KEY`); `--redact-map` writes the table for your own use.
- Signed scans carry an ML-DSA-65 (FIPS 204) signature, `manifest.json.mldsa.sig`, next to the Ed25519 one.
  `keycensus keygen` makes both keys (`--algorithm` for one); `keycensus verify` checks every key in the public
  key file and `--require-ml-dsa` insists on the post-quantum one. Keys and manifests from earlier versions
  still work. `serve` publishes `/manifest.json.mldsa.sig`.
- PCI DSS 3.6.1.2, 3.6.1.3 and 3.6.1.4 in the control catalogue. Default policy pack 2026.12.1.

## 0.23.0 — 2026-12-07

**keycensus's own credentials from Vault with AppRole.**

- `secrets.vault.auth: approle`: the role ID from `role_id_file`, `role_id_env` or inline, the secret ID from
  `secret_id_file` or `secret_id_env` (never the config file), optionally response-wrapped
  (`secret_id_wrapped: true`), and `mount` for a non-default path. See docs/SECRETS.md.
- Vault tokens from AppRole and Kubernetes auth are renewed by logging in again at 80% of their lease, or once
  after a 403; a wrapped secret ID is unwrapped once and reused. With `auth: token`, a `token_file` is read
  again after a 403, so a Vault Agent's rotation is picked up.
- The `secrets:` block is checked when the config loads: the auth method, a role ID source, no inline secret ID.
- `keycensus doctor` names the fix when keycensus cannot fetch its own credential: a refused role or secret
  ID, a used wrapping token, a path the policy does not allow.
- `deploy/vault/keycensus-secrets.hcl` (read `secret/data/keycensus/*`) and `deploy/vault/keycensus-approle.sh`
  (policy, role with short tokens and optional CIDR binding, role ID and wrapped secret ID).
- The README's sample config reads the HSM PIN from Vault.
- Docs since 0.22.0: the interactive 3D map (docs/3d) and the README images built from a sample estate by
  `packaging/readme/make_images.py`; PyPI and the release binaries are integration-tested.

## 0.22.0 — 2026-12-05

**Chrome's distrust of P-256 CA keys (Chrome 164, 2027-03-15).**

- New rule `chrome-p256-ca`: a certificate whose chain includes an ECDSA P-256 CA key Chrome trusts, or a
  publicly trusted P-256 CA certificate in a file or secret. High until 2027-03-15, critical from then (a
  `schedule` in the default pack). Private CAs are outside Chrome's rule and get nothing. See
  docs/CHROME-P256.md.
- `keycensus/data/chrome-p256-cas.json`: the 323 P-256 CA keys Chrome trusts as of 2026-12-05, and the key
  identifiers of every Chrome-trusted CA, built from CCADB with the key type read from each certificate
  (`packaging/chrome/update_p256_cas.py` rebuilds it).
- The TLS collector records every CA certificate the server sends (Python 3.13+), as certificate assets with
  `served_chain_of` and `chain_position`; the identity layer links them by `issued-by`.
- The container image, the binaries and the release builds move to Python 3.13; CI tests 3.11, 3.12 and 3.13.
- Default policy pack 2026.12.0.

## 0.21.0 — 2026-11-19

**`keycensus init`, PyPI, Homebrew and single-file binaries.**

- `keycensus init` lists the source types, marks the ones the machine looks set up for, asks the few settings
  each needs, and writes the config. Secrets are never asked for: it asks which environment variable holds
  each one and checks that it is set. It then tests every source with `doctor`, names the extra a missing
  library needs, and runs the first scan. `-s TYPE`, `-y`, `--no-scan`, `--force`, `-o`, `--out-dir`.
- A release workflow (`.github/workflows/release.yml`) runs on `v*` tags: wheel and sdist, single-file
  binaries for Linux x86_64 (built on Debian 12, glibc 2.36) and macOS arm64, each installed on a clean machine
  and run through `init` and a scan (`packaging/smoke.sh`); publish to PyPI by trusted publishing; binaries,
  `SHA256SUMS`, build provenance and a Homebrew formula attached to the GitHub release.
- `packaging/build-binary.sh` builds the binary with PyInstaller, with every optional collector library.
- Package metadata: SPDX license expression, project URLs, classifiers. The README diagram uses an absolute
  URL so it shows on PyPI. docs/INSTALL.md.

## 0.20.0 — 2026-11-19

**SARIF output, and observed use tested against a real Vault.**

- `-f sarif` writes `keycensus.sarif` (SARIF 2.1.0), and `keycensus serve` serves `/findings.sarif`. One rule
  per finding type and one result per finding; code findings point at file and line, relative to the directory
  the scan runs in; findings on keys in key stores carry a logical location. Levels and `security-severity`
  follow GitHub code scanning's bands, and each result has a stable fingerprint. See docs/SARIF.md.
- The compose smoke test in CI turns on Vault's file audit device, makes Transit calls with two tokens (one
  refused) and checks what `keycensus usage` reports. Observed use is now integration-tested for Vault.
- The OASIS SARIF 2.1.0 schema is in the test fixtures, and every SARIF test validates against it.

## 0.19.0 — 2026-11-19

**Observed use from audit logs.**

- keycensus reads AWS CloudTrail, the HashiCorp Vault file audit device, Azure Key Vault `AuditEvent`
  diagnostic logs and Google Cloud Audit Logs (Data Access, Cloud KMS) from files, and records on each key
  who called it, which operations, how many calls, refused calls, and the first and last call, with the
  window the logs cover. See docs/OBSERVED-USE.md.
- `observed_use` is kept apart from `used_by` (allowed to use) and `applications` (declared). Each caller is
  compared with the authorised consumers (`authorized`), and the authorised consumers that made no call are
  listed (`authorized_not_seen`). A key no log covers has `observed_use: null`: unknown, not unused.
- Configure with a `usage:` block (`logs`, optional `window_days` and per-log `sources`); `keycensus scan`
  reads the logs after linking. `keycensus usage` reads logs against a saved scan, with `--log TYPE:PATH`
  and `--window-days`.
- New finding `key-not-used` (info): an active key a log covers with no successful call in the window.
- inventory.json: a `usage` block (each log's window, counts, covered scopes, and keys used that are not in
  the inventory) and summary counts `assets_usage_covered`, `assets_used`, `assets_not_used`.
- The HTML report adds "Observed use", "Authorised, not seen" and "Covered, not used"; the CBOM carries
  observed-use properties; the CSV gains an `observed_use` column; Prometheus gains
  `keycensus_assets_usage_covered`, `keycensus_assets_not_used` and `keycensus_audit_log_calls`.

## 0.18.0 — 2026-11-19

**Asset identity and relationships.**

- The same certificate or key pair seen in several places is one asset with several observations:
  certificates by fingerprint, keys by the SHA-256 of their public key, AWS KMS multi-region keys by their
  `mrk-` key id. Names never match. Each place keeps its own record and findings. See docs/IDENTITY.md.
- Collectors record `public_key_sha256` wherever they see a public key: every certificate, key files,
  keystores, OpenSSH keys, hard-coded keys in code, Vault Transit asymmetric keys and Azure Key Vault RSA and
  EC keys. Certificates also record their subject and authority key identifiers.
- Relationships: `certifies` (a certificate and its key), `issued-by` (a certificate and the CA certificate
  that issued it, by key identifier) and `backed-by` (an Azure Key Vault certificate and its key). Key
  versions are reported per identity. Wrapping-key links are not covered yet.
- inventory.json: each asset names its `identity`; new `identities` and `relationships` lists; the summary
  adds `assets_distinct`, `assets_in_several_places` and `relationships`.
- CBOM: one component per identity, with `evidence.occurrences` for each place and `dependsOn` edges for the
  relationships. Single records keep their asset id as `bom-ref`.
- The HTML report counts distinct assets and lists assets seen in more than one place and the relationships;
  the executive summary counts each certificate and key pair once.
- `keycensus diff` marks a removed record still seen elsewhere, and change alerting reports it as
  `asset-copy-removed` (digest) instead of `asset-removed` (page).
- Metrics `keycensus_assets_distinct` and `keycensus_assets_in_several_places`.
- Docs: `keycensus doctor`, the Kubernetes collector (kind with cert-manager), the Dependency-Track round-trip
  and CycloneDX 1.7 output move to integration-tested. Their CI jobs have passed on GitHub Actions since
  0.16.0, including Dependency-Track 4.14.6 importing nothing, as docs/DEPENDENCY-TRACK.md says.
- Docs: the "Who uses this key" diagram now counts 7 of 17 sources with consumers (Kubernetes added), lists
  every source without consumers, drops the stale "new" badge on AD CS, and says Dependency-Track 5.1 or
  later is needed for the graph.

## 0.17.0 — 2026-11-14

**Versioned policy packs.**

- A policy is now a pack with a `version`, an `effective` date, a `review_by` date and `references`. The
  built-in `default` pack is `default@2026.11.0`. A new built-in pack, `nist-pqc`, grades the quantum
  findings up on NIST IR 8547's dates (2031-01-01 and 2036-01-01).
- Rules can take effect on a date (`effective:`), change severity on dates (`schedule:`), apply to some
  kinds, sources or source types only (`applies_to:`, also at pack level), and cite your own `controls`
  and `references`. Packs `extend` a built-in pack and list only what changes.
- keycensus refuses a pack with an unknown rule id (and suggests the closest name), an unknown setting, a
  bad severity or an unreadable date. A misspelt rule name used to change nothing, silently.
- Every scan records the pack under `policy_pack` in inventory.json (name, version, digest, source, dates,
  review status, upcoming dated changes); every finding records `policy: name@version`. The CBOM carries
  `keycensus:policy` and `keycensus:policyDigest`, the audit log records the pack with `scan.start`, and
  the HTML report and console show it, with a warning when the review date has passed.
- `keycensus diff` tags each new and resolved finding with a cause (`asset`, `policy` or `time`), lists
  findings whose severity changed under `findings_regraded`, and names both packs when the policy changed.
- New commands: `keycensus policy show [--as-of DATE] [--json]`, `keycensus policy validate`,
  `keycensus policy diff OLD NEW`. `keycensus rules` takes `--policy`. `keycensus validate` loads the pack.
- Metrics `keycensus_policy_info` and `keycensus_policy_review_overdue`, and the alert
  `KeycensusPolicyReviewOverdue`.
- The audit log's policy hash for a built-in pack named in the config is now that pack's, not always the
  default's.

## 0.16.0 — 2026-11-06

**The Kubernetes collector against a real cluster in CI, and CBOM components Dependency-Track keeps apart.**

- New CI job `kubernetes`: a kind cluster with cert-manager 1.21, seeded by
  `tests/integration/kind_seed.sh` with a TLS secret mounted by a Deployment, an Opaque secret holding an
  EC key, a cert-manager Certificate with `rotationPolicy: Never`, and a namespace the service account
  may not read. RBAC is `deploy/kubernetes/keycensus-reader.yaml` with its ClusterRoleBinding replaced by
  RoleBindings, as the file's header suggests. The job checks that the scan finds each asset, its
  consumer and the `key-reuse-on-renewal` finding, reads nothing from the forbidden namespace, exits 6 with
  `--require-complete`, and that `doctor` names the namespace and the file.
- Kubernetes with RoleBindings per namespace: a namespace that cannot be read is a gap for that namespace
  only. Before, a denied pod, ingress or cert-manager listing in one namespace stopped the listing for the
  rest, and a forbidden ClusterIssuer list made every namespaced scan partial. ClusterIssuers are now an
  optional read, with a doctor remedy.
- CBOM: key, certificate, endpoint and code components carry their source as `group`, in 1.6 and 1.7.
  Dependency-Track merges components with the same group, name and version, and used to merge a key named
  "Ed25519" into the Ed25519 algorithm component. The Dependency-Track job now fails if any asset
  component is merged.

## 0.15.0 — 2026-11-06

**A Dependency-Track round-trip in CI, and docs that say what Dependency-Track keeps.**

- New CI job `dependency-track`: builds a linked CBOM (certificates, keys, algorithms, two applications,
  findings), uploads it with `keycensus upload dtrack` into a fresh Dependency-Track 5.1.2, exports the
  project back as CycloneDX 1.6 and 1.7 and compares the two. It checks that every component comes back
  with its type and `keycensus:*` properties and that every dependency edge survives, and records what does
  not (`cryptoProperties`, findings) in the job summary. A third run checks that Dependency-Track 4.14.6
  refuses the CBOM rather than importing part of it.
- `keycensus upload dtrack --wait` now fails when Dependency-Track 5 reports that it could not process
  the BOM, instead of printing "processed".
- Corrected docs/DEPENDENCY-TRACK.md, docs/CBOM.md and the FAQ. Reading Dependency-Track's source while
  writing the job showed that 4.x has no component type for cryptographic assets, that 5.1 does not store
  `cryptoProperties`, and that no version imports findings embedded in a BOM. The docs had said
  Dependency-Track kept all three since 4.11.

## 0.14.0 — 2026-11-06

**`keycensus doctor`, and coverage for the sources that were complete-or-failed.**

- `keycensus doctor -c keycensus.yml` runs the sources and, for each one, says what it reached, what it
  could not reach and why, and what to change: the missing permission, the file in `deploy/` that grants
  it, or the option to fix. `-i inventory.json` explains a scan that already ran, `-s` picks sources,
  `--json` is for scripts. It exits 2 on a failed source and 6 on a partial one, like
  `scan --require-complete`.
- Failures are classified (missing dependency, configuration, TLS trust, refused credentials, denied
  access, network) and each gets a remedy specific to the source type, such as `pip install
  'keycensus[aws]'`, read on `sys/mounts` for Vault, or the PKCS#11 library path.
- Vault reports `mounts` and `items`. A Transit or PKI mount the token cannot list makes the source
  partial instead of failing it, and keys in that mount are carried forward. A denied ACL policy read is
  recorded as an optional permission.
- PKCS#11 reports `tokens` and `objects`; an object whose attributes cannot be read is a gap instead of a
  log line.
- AD CS reports `directory` and `exports`. A domain controller that is down, or one missing export, no
  longer fails the source when the other parts can be read; rows without a readable certificate are a gap.
- CipherTrust and KeySafe 5 report their key listing: a page that fails after the first, or a KeySafe 5
  listing cut off at 1000 pages, makes the source partial and keeps what was read.
- Tests check that every optional permission a collector records has a remedy, that the grant it names is
  in the `deploy/` file it points to, and that the shipped AWS policy leaves nothing to fix under moto's
  IAM evaluation.
- The compose smoke test runs `doctor` against the demo, and again with a Vault token whose policy lacks
  one PKI path, and checks it names that mount and `deploy/vault/keycensus-policy.hcl`.
- New: [docs/DOCTOR.md](docs/DOCTOR.md).

## 0.13.0 — 2026-11-05

**CycloneDX 1.7, with algorithm names from the CycloneDX Cryptography Registry. 1.6 stays the default.**

- `--cbom-version 1.7` on `scan` and `link`, or `cbom: {version: "1.7"}` in the config (also used by
  `serve` for `/cbom.json`), writes a CycloneDX 1.7 CBOM. CI validates it against the official 1.7 schema,
  including the registry's family and curve enums.
- Algorithm components in 1.7 carry `algorithmFamily` and a name built from the family's registry pattern
  (`RSA-OAEP-SHA-256-3072`, `ECDSA-P-256`, `AES-256-GCM`, `ML-KEM-768`), and `ellipticCurve` registry IDs
  (`nist/P-256`) instead of `curve`. Keys and certificates link to their algorithms with
  `relatedCryptographicAssets` instead of the deprecated `algorithmRef`, `subjectPublicKeyRef` and
  `signatureAlgorithmRef`. Certificate signature algorithms use registry names (`RSA-PKCS1-1.5-SHA-256`).
- A family is set only when the source establishes it. An RSA key with no known padding scheme, or an EC
  key used for both signing and key agreement, gets no family and a `keycensus:registryNote` saying why.
- The `code` collector now reports RSA padding and hash: Java transformations and signature names, Go's
  `rsa.EncryptOAEP`, `SignPSS` and `SignPKCS1v15`, Python's `padding.OAEP` and `padding.PSS`, .NET's
  `RSAEncryptionPadding` and `RSASignaturePadding`, and WebCrypto's `RSA-OAEP`, `RSA-PSS` and
  `RSASSA-PKCS1-v1_5`. Groups with a scheme are labelled, for example `RSA-3072 (OAEP, SHA-256)`.
- AWS KMS RSA keys with `KeyUsage: ENCRYPT_DECRYPT` are recorded as OAEP, the only RSA encryption KMS
  supports.
- The registry (`cryptography-defs.json`, spec release 1.7.2) ships inside the package.
- 1.6 output keeps its names and `bom-ref`s; it gains the properties `keycensus:registryName`,
  `keycensus:registryFamily` and `keycensus:registryNote`.
- The roadmap's teams-and-scale release (agent and server, web UI, tickets) moves to 0.14.0.

## 0.12.0 — 2026-11-05

**Trustworthy results: what was inspected, what was missed, and what backs each finding.**

**A scan that could not look never closes anything**

- Before this release, a source that failed or lost a permission made its assets look "removed" and their
  findings "resolved" in diffs and change alerts. Now an asset missing from a failed source, or from the
  part of a partial source that was not scanned, is *unverified*: `diff` lists it under
  `assets_unverified` and its findings under `findings_unverified`, and change alerts say
  `asset-unverified` (digest) and `finding-unverified` (ignore) instead of `asset-removed` (page) and
  `finding-resolved`.
- `scan --baseline` and `serve` carry those assets forward into the new inventory with `observed: false`
  and `last_observed`, so the report and CBOM still show them, and their findings stay open with
  `verified: false` ("not re-verified" in the report). `--no-carry-forward` turns it off.
- A real deletion in a scope that was fully scanned is still `asset-removed`.

**Complete, partial and failed sources, with coverage**

- Every source reports `status` (complete, partial, failed) and `coverage`: per scope, how many items were
  expected, scanned, denied, unavailable or failed, plus optional permissions that were denied. When the
  total cannot be discovered, it says so.
- Instrumented: AWS (accounts, regions, keys, and denied optional reads such as `kms:ListGrants`), Azure
  (subscriptions, vaults), GCP (projects, locations, now scanned one by one), Kubernetes (namespaces,
  cert-manager), files (paths, files) and Certificate Transparency (domains). Other collectors are
  complete or failed.
- `scan --require-complete` exits 6 unless every source scanned its whole scope.
- New change kind `source-partial` (page): a source that was complete now misses part of its scope.
- The report opens its executive summary with what the scan covered; the sources table shows status and
  coverage; unobserved assets and unverified findings are marked.
- Metrics: `keycensus_source_complete`, `keycensus_source_coverage`, `keycensus_source_assets_not_observed`,
  and a `KeycensusSourcePartial` alert rule. The compose smoke test now requires every demo source to be
  complete.

**FIPS claims backed by evidence**

- The CBOM used to say `certificationLevel: fips140-3-l3` for any asset with `fips_validated: true`. It now
  states a standard and level only from a CMVP certificate recorded in the source's new `fips_evidence`
  block (standard, level, certificate, module, version, status ...). A vendor claim alone is `unknown`;
  assets that disagree get no level on their shared algorithm component.
- Each asset carries `fips_evidence` (`basis`: cmvp-certificate, configured or vendor-documentation), also
  in the CBOM properties and the CSV.
- Collector comments that stated vendor FIPS levels as fact were reworded.

**Roadmap and qualification**

- New [docs/ROADMAP.md](docs/ROADMAP.md): stages (planned, implemented, integration-tested,
  field-validated) and an acceptance criterion for every item. The README's tick list is gone; history
  stays in this changelog.
- New [docs/QUALIFICATION.md](docs/QUALIFICATION.md): what each collector was tested against, its stage
  and known limits. Corrects the README, which had ticked live Azure/GCP integration tests that have not
  run yet.
- CONTRIBUTING asks for qualification runs instead of collectors that now exist.
- Helm chart 0.5.1, `appVersion` 0.12.0.

## 0.11.0 — 2026-11-04

**Discovery: what nobody listed.**

**LDAP StartTLS** (`network`, `tls`)

- Port 389 is now in network discovery's default ports as `ldap-starttls`: keycensus sends the LDAP StartTLS
  extended request (no bind, no credentials) and runs the TLS, legacy-version and key exchange probes over
  the upgraded connection. The `tls` collector takes `ldap://host[:port]` and `ldaps://host[:port]` endpoints.
- An LDAP server that refuses StartTLS is reported as `protocol: LDAP` with an `ldap-cleartext` finding
  (medium). Tested against OpenLDAP slapd.

**Certificate Transparency** (`ct`, new)

- Every public certificate issued for your domains and subdomains, from Cert Spotter (default, returns the
  certificates) or crt.sh, as `certificate` assets with key algorithm, issuer, SANs and expiry.
- `expected_issuers`: a certificate from any other CA gets `ct-unexpected-issuer` (high).
- Pagination, `Retry-After` on 429, retries on 5xx, API key through any secret reference.

**Keystores and SSH keys** (`files`, the `pem` collector under a clearer name)

- New shared parser (`keycensus/collectors/keyfiles.py`) for PEM, DER, PKCS#12, JKS, JCEKS and OpenSSH.
- PKCS#12: protection read without a password; contents with `keystore_passwords` or a well-known password.
  JKS/JCEKS: every entry and certificate chain without a password, JCEKS secret keys included; the
  password only checks the integrity digest.
- SSH: private keys (algorithm, cipher, passphrase or not), `*.pub`, `authorized_keys` (with options),
  `known_hosts` (hashed hosts, `@cert-authority`), host keys and OpenSSH certificates, each with its role and
  an `ssh-keygen -l` fingerprint.
- `keystore-weak-protection` (medium): JKS/JCEKS, legacy PKCS#12 (RC2, 3DES, SHA-1 MAC), no password or
  `changeit` and friends. A PKCS#12 with an unknown password is reported as locked.
- Plain PEM keys keep their asset ids, so diffs against older scans do not churn.

**Kubernetes** (`kubernetes`, new, `pip install "keycensus[kubernetes]"`)

- TLS secrets (leaf certificate, whether `tls.key` matches `tls.crt`), Opaque secrets (any key, certificate
  or keystore in a value), cert-manager Certificates matched to their secret (issuer type, key algorithm,
  rotationPolicy, Ready), and `used_by` from the pods and ingresses that use each secret.
- `key-reuse-on-renewal` (low) for `rotationPolicy: Never`.
- RBAC kit in `deploy/kubernetes/`; Helm chart 0.5.0 adds `rbac.kubernetesSource` (off by default, and the
  service account token stays unmounted unless it is on). Mock-verified with the official client.

**Code scanning** (`code`, new)

- Hard-coded private keys in any file, including ones pasted into string literals with escaped newlines,
  concatenation or YAML blocks, OpenSSH keys and committed keystores: `hardcoded-private-key` (critical).
  Placeholders are ignored, test paths are flagged, and the key itself is never stored.
- Crypto API calls in Python, Java/Kotlin/Scala/Groovy, Go, JavaScript/TypeScript, C# and C/C++ (OpenSSL),
  grouped per algorithm, size, curve and mode, with every call site. New `algorithm` asset kind; in the CBOM
  these are algorithm components with CycloneDX `evidence.occurrences`.
- `weak-hash` (MD5, SHA-1), `weak-cipher-mode` (ECB, including Java's bare `Cipher.getInstance("AES")`),
  plus `weak-algorithm`, `weak-key-size` and the quantum rules on code. `keycensus:ignore` skips a line.

**Also**

- `weak-algorithm` covers RC2, Blowfish, IDEA and CAST5. SHA-2 and SHA-3 are classified as quantum-safe,
  MD5 and SHA-1 as broken.
- For hard-coded keys, `key-exportable`, `key-software-backed` and `no-creation-date` are not raised.
- The executive summary and the report's PQC bar count keys and certificates only, not code call sites.
- Change alerts: a certificate that disappears after its expiry date, and a code call site that disappears,
  are `asset-retired` (digest), not `asset-removed` (page). An SSH `.pub` file next to its private key is
  folded into it, like other key pairs.
- CI installs slapd for the StartTLS tests and renders the chart with `rbac.kubernetesSource=true`.

## 0.10.0 — 2026-11-04

**An executive summary at the top of the report.**

- `report.html` now opens with the share of keys and certificates that are quantum-vulnerable, split
  by use (encrypt and key agreement, the harvest-now-decrypt-later exposure; signing and certificates;
  purpose unknown), and a table of what must move before each date in docs/PQC-TIMELINE.md: broken
  crypto now (PCI DSS 12.3.3), key establishment by 31 Dec 2030 and signatures by 31 Dec 2031 (EO 14412,
  IR 8547 deprecation), and everything by 31 Dec 2035 (IR 8547 disallowed). Each row gives the keys and
  certificates, the endpoints, the days left, who the date binds, and how many assets are still valid on
  the date. Probed endpoints are split into classical, hybrid and pure ML-KEM.
- A key that both signs and decrypts falls due at the earlier date. Keys with no recorded purpose
  appear only in the 2035 row and are called out. Hybrid endpoints meet the 2030 date and are not
  counted as due.
- The same summary is in `inventory.json` (`executive`), in the `keycensus scan` console output, and in
  Prometheus: `keycensus_quantum_vulnerable_ratio`, `keycensus_pqc_milestone_assets{milestone,date,kind}`,
  `keycensus_pqc_milestone_days_left{milestone,date}`.
- Helm chart 0.4.1, `appVersion` 0.10.0.

## 0.9.0 — 2026-11-04

**Sign in with your identity provider, and timestamps a third party vouches for.**

**OIDC for `serve`** (`serve.auth.oidc`)

- Browsers: authorization code flow with PKCE (S256), `state` bound to a short-lived signed cookie,
  `nonce` checked in the ID token, then keycensus's own HMAC-signed session cookie (HttpOnly,
  SameSite=Lax, Secure on https). The provider's tokens are never stored. `/login`, `/logout`, and an
  unauthenticated browser request is redirected to sign in.
- Machines: `Authorization: Bearer <JWT>` from the provider (client credentials, workload identity),
  checked for issuer, audience, expiry and signature.
- JWTs are verified against the provider's JWKS (RS/PS/ES 256-512 and EdDSA; never `none` or HMAC), with
  a JWKS refetch when a new key id appears (key rotation). The discovery issuer must match exactly.
- Who may in: `allowed_emails`, `allowed_domains`, `allowed_groups`, `allowed_subjects`; at least one is
  required. Claims missing from the ID token come from userinfo, only for the same subject. Only the
  `email` claim is used for email and domain rules, never `preferred_username`.
- Works alongside static tokens; OIDC alone satisfies the "no unauthenticated non-loopback serve" rule.
- Audit events: `serve.login`, `serve.login_failed`, `serve.logout`; reads are recorded as
  `oidc:<email>` or `jwt:<subject>`.
- Tested end to end against `oidc-provider`, a certified OpenID provider, and in CI against a scripted
  provider.

**RFC 3161 timestamps** (`signing.timestamp`)

- After signing, keycensus sends the SHA-256 of the signature to a TSA (several `urls`, tried in order) and
  stores the reply as `manifest.json.tsr`; `serve` serves `/manifest.json.tsr`.
- Checked on arrival and by `keycensus verify`: status, message imprint, nonce, the CMS signature, the
  timeStamping EKU, validity at the stamped time, and the chain to `ca_file` / `--tsa-ca-file`.
  `--require-timestamp` fails a folder without a trusted timestamp. `required: true` fails a scan whose
  timestamp could not be obtained.
- The `.tsr` is standard: `openssl ts -verify` accepts it. Verified against FreeTSA and DigiCert.
- New core dependency: `asn1crypto` (pure Python), for the RFC 3161 and CMS structures.

## 0.8.0 — 2026-11-04

**Safe to leave running.** Stage 1 of the roadmap: the report and CBOM need a token, every scan can be
signed and audited, credentials can come from a secret store, and the image itself is signed.

**`serve` needs a token**

- Listens on 127.0.0.1 by default. On any other address it refuses to start without a token, unless
  `serve.allow_unauthenticated` (or `--insecure-no-auth`) says a proxy in front authenticates.
- Named tokens under `serve.auth.tokens` (any secret reference), plus `$KEYCENSUS_SERVE_TOKEN` as a
  token named "default". `Authorization: Bearer`, or Basic in a browser with the token as the password.
  Tokens are kept only as SHA-256 digests and compared in constant time; 16 characters minimum.
- `/metrics`, `/healthz` and the new `/livez` stay public (configurable with `public_paths`); everything
  else needs a token.
- HTTPS with `serve.tls` or `--tls-cert/--tls-key`. Security headers on every response.
- `serve.listen` and `serve.port` in the config; `--listen` and `--port` still override.
- **Upgrade note:** the image sets `KEYCENSUS_LISTEN=0.0.0.0`, so a container now needs
  `KEYCENSUS_SERVE_TOKEN` (or `allow_unauthenticated`) to start. The Helm chart creates a token Secret;
  the demo compose file allows unauthenticated access and publishes the port on 127.0.0.1 only.

**Secrets from a secret store**

- Every `<key>_env` option also accepts `<key>_vault` (HashiCorp Vault KV v1/v2; token or Kubernetes
  auth), `<key>_aws_secret` (AWS Secrets Manager), `<key>_azure_secret` (Azure Key Vault) and
  `<key>_gcp_secret` (GCP Secret Manager), with `#field` for JSON secrets. Backends are configured in a
  top-level `secrets:` block and only contacted when used; values are cached for 5 minutes.

**Audit log**

- `audit: {path, hmac_key_env}` appends one JSON object per line, each carrying the previous entry's
  hash (HMAC-SHA-256 when a key is set): `scan.start` (config and policy hashes, each source's credential
  references), `scan.end` (results and output hashes), `config.changed`, `serve.read` (path, token name,
  client), `serve.denied`, `webhook.sent` (endpoint host only) and `scan.signed`. A `.head` file keeps the
  chain going across log rotation.
- `keycensus audit verify FILE` checks every link and reports the first edited or missing entry.

**Signed scan records**

- `signing: {private_key_file}` writes `manifest.json` (SHA-256 of every output, version, config and
  policy hashes, key fingerprint) and an Ed25519 signature next to the outputs. `serve` signs each rescan
  and serves `/manifest.json` and `/manifest.json.sig`.
- `keycensus keygen` creates the key pair (never overwrites); `keycensus verify OUT --public-key ...`
  checks the signature and every file, and exits 1 on any difference.

**Least-privilege kits** in `deploy/`: an AWS member role (CloudFormation, for a StackSet) and scanner
policy, an Azure custom role, a GCP custom role, a Vault policy and an AD account checklist; summarized
in the new [docs/PERMISSIONS.md](docs/PERMISSIONS.md).

**Signed releases**: the publish job signs the GHCR image with Sigstore (keyless), attaches an SPDX SBOM
attestation and SLSA build provenance. SECURITY.md has the `cosign verify` and `gh attestation verify`
commands.

**Helm**: a generated serve token Secret, liveness on `/livez`, every `config` block now reaches the
config file (it used to pass only `policy` and `sources`), and `appVersion` corrected to 0.8.0.

## 0.7.0 — 2026-11-03

**Hybrid key exchange, network discovery and cloud-wide discovery.** Three roadmap items.

**Key exchange: classical, hybrid or ML-KEM**

- The `tls` collector now reports the TLS 1.3 key exchange group each endpoint negotiates
  (`key_exchange` on the asset, `probe_pqc: true` by default). keycensus writes its own ClientHello,
  offering X25519MLKEM768 the way browsers do, and reads the group from the server's first reply, which
  TLS 1.3 sends unencrypted. A second probe offers only post-quantum groups and lists every one the server
  accepts, so "supports the hybrid but prefers X25519" is visible. The handshake is never finished and no
  OpenSSL 3.5 is needed. Tested against OpenSSL 3.5 and Go 1.24 servers.
- New quantum class `hybrid`. X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
  mlkem768x25519-sha256 and sntrup761x25519-sha512 are hybrid; MLKEM512/768/1024 are quantum-safe; x25519,
  the NIST curves and finite-field DH are quantum-vulnerable. The pre-FIPS 203 X25519Kyber768Draft00 and
  NTRU Prime hybrids are noted as not NIST algorithms.
- New rules: `quantum-vulnerable-key-exchange` (medium; NIST IR 8547, EO 14412, PCI 12.3.3), whose
  remediation says when the server already accepts a hybrid and only its preference order is wrong, and
  `hybrid-key-exchange` (info): allowed by NIST IR 8547 but temporary.
- New change kind `pq-key-exchange-lost` (pages by default; also in the `KeycensusCryptoWeakened` alert)
  for an endpoint that falls back from hybrid or ML-KEM to classical; `pq-key-exchange-gained` is ignored.
- `key_exchange` is in the CBOM (`keycensus:keyExchange`, `keycensus:pqKeyExchangeSupported`), the CSV,
  diff mode and the HTML report, which counts endpoints by key exchange class.

**SSH**

- New `ssh` collector. Reads the banner and the server's KEXINIT, which SSH sends before any login, and
  records the offered key exchange, host key, cipher and MAC algorithms. `key_exchange` is what a current
  OpenSSH client would negotiate. Tested against OpenSSH 9.6.
- New rule `ssh-weak-algorithm` (high): SHA-1 key exchange or `ssh-rsa`, DSA, CBC/RC4/3DES/Blowfish, MD5
  or truncated SHA-1 MACs. The `tls-*` rules no longer run on non-TLS endpoints.

**Network discovery**

- New `network` collector: TCP connect to every host and port in CIDR ranges (default ports 443, 8443,
  636, 3269 and 22), then the TLS, LDAPS or SSH probe on each open port. Refuses public ranges and ranges
  over 4096 addresses unless told otherwise; `exclude` ranges are never touched.

**Cloud auto-discovery**

- `aws-kms`: `organization: true` scans every ACTIVE account in the AWS Organization by assuming
  `member_role` in each; `regions: all` scans every enabled region. Assets carry `account_id` and `region`.
- `azure-keyvault`: `discover: true` scans every Key Vault and Managed HSM in every enabled subscription
  (or the listed `subscriptions`). Assets carry `subscription_id`, `resource_group` and `vault`.
- `gcp-kms`: `discover: true` scans every ACTIVE project from Cloud Resource Manager (narrowed by
  `project_query`, or an explicit `projects` list). Projects without the Cloud KMS API are skipped quietly.
- In all three, one account, subscription, vault, project or region that fails is logged and skipped; the
  source fails only when every target fails. Mock-tested (moto, recorded responses), not yet run against a
  real organization.

Docs: COLLECTORS (key exchange, `ssh`, `network`, discovery sections), POLICY, CBOM, ALERTING,
COMPLIANCE, PQC-TIMELINE, ARCHITECTURE, FAQ, SECURITY, README and the example config.

## 0.6.1 — 2026-11-03

**NIST IR 8547 is final.** NIST published the final *Transition to Post-Quantum Cryptography
Standards* on 27 October 2026. This release brings the control text, finding text and docs in line
with it and with Executive Order 14412. No rule fires differently; findings cite different controls.

- `NIST-IR-8547` now describes the final report: RSA, ECDSA, EdDSA, DH and ECDH deprecated after
  2030 and disallowed after 2035 at every security strength (the 2024 draft deprecated only the
  112-bit sizes in 2030), and SHA-1 disallowed in FIPS 140 modules after 2030.
- New control `US-EO-14412`: federal high value assets and high-impact systems move to post-quantum
  key establishment by 31 Dec 2030 and signatures by 31 Dec 2031. `quantum-vulnerable-encryption`
  and `quantum-vulnerable` cite it.
- `quantum-reduced` (AES-128/192, short HMAC) no longer cites IR 8547, because the final report keeps
  AES-128/192/256 and SHA-2. The finding stays as an info-level margin note with no control; turn it
  off with `quantum-reduced: {enabled: false}` if you follow NIST's reading.
- `deprecated-signature-hash` also cites IR 8547.
- `quantum-vulnerable-encryption` remediation names ML-KEM-768, NIST's recommended default, and
  calls hybrids a bridge rather than the end state. ML-KEM-512 assets note the 768 default.
- New [docs/PQC-TIMELINE.md](docs/PQC-TIMELINE.md): FIPS 203/204/205 (Aug 2024), PCI DSS 12.3.3
  (Mar 2025), the G7 Cyber Expert Group roadmap (Jan 2026), EO 14412 (Jun 2026), the DigiCert
  Quantum Readiness Outlook (Jul 2026) and IR 8547 final (Oct 2026), each with its source and what
  keycensus gives you for it. COMPLIANCE.md gains US federal and financial-sector sections; POLICY.md,
  CBOM.md and the README are updated.
- Roadmap: hybrid key exchange in the `tls` collector, and a mapping to the NIST / CISA CBOM minimum
  elements once EO 14412's guidance is published.

## 0.6.0 — 2026-10-16

**Microsoft AD CS.** Most Windows estates run their internal PKI on Active Directory Certificate
Services, and until now keycensus only saw its certificates after they landed on a disk or a port.
The new `adcs` collector reads the PKI at the source.

- **From Active Directory (LDAP):** every enterprise CA certificate, the trusted roots, the
  NTAuth and AIA stores, and the templates each CA publishes with their crypto settings (minimum
  key size, key algorithm for v3+ templates, validity, hash, exportable private key, key archival,
  enrollee-supplied subject). A certificate that sits in several stores is one asset with all its
  stores listed. Any domain account can read this; nothing on the CA servers is touched.
- **From the CA database:** issued certificates, read from a `certutil -view ... csv` export run on
  each CA, since the database has no remote interface outside DCOM. Handles UTF-16 output, PEM in
  quoted cells, `EMPTY` nulls and English display-name or schema-name headers; `field_map` covers
  localised ones. Expired and revoked certificates are skipped by default (`include_expired`,
  `include_revoked`). A file with no certificate column, or none that parse, fails the source
  rather than reporting an empty CA.
- With both configured, template OIDs in the export resolve to template names.
- The requester of each issued certificate is recorded in `used_by` (`via: enrollment`), so
  `principal:` selectors in `applications:` can link certificates to the machine or service
  account that holds the key.
- A simple bind over plain `ldap://` is refused; use `ldaps://`, `start_tls: true` or
  `auth: kerberos`.
- New extras: `keycensus[adcs]` (ldap3) and `keycensus[adcs-kerberos]` (ldap3 + gssapi). `all`
  includes ldap3.

**Policy**

- New rule `adcs-template-weak-key-size` (medium, PCI DSS 3.7.1, SP 800-131A): a CA publishes a
  template whose minimum key size fails the `weak-key-size` test, so it will keep issuing weak
  certificates until the template changes.
- `cert-long-validity` no longer fires on CA certificates. The 398-day limit is for end-entity
  certificates, and a 10-year issuing CA is normal. This also removes the finding from CA
  certificates found by the `pem` collector.

Tested against ldap3's in-memory directory and `certutil`-shaped exports; not yet against a live
forest. Docs: [docs/COLLECTORS.md](docs/COLLECTORS.md), plus updates to the README, POLICY,
LINKING, COMPLIANCE, ARCHITECTURE, FAQ, SECURITY and CONTRIBUTING pages.

## 0.5.0 — 2026-09-03

**Who uses this key — the last two gaps.** AWS grants, GCP IAM bindings and CipherTrust owners have
fed `used_by` since 0.3.0; Azure was the one cloud that could not answer, and SPDX users could not
declare an application at all.

**Azure RBAC consumers** (`include_rbac`, on by default)

- Azure authorizes three different ways and the collector reads whichever the vault uses: ARM role
  assignments at the vault scope for RBAC vaults, `properties.accessPolicies` for the older model,
  and the HSM's own data-plane local RBAC for Managed HSM — which needs no ARM call and no extra
  permission at all.
- Roles that only *list* (Key Vault Reader, Managed HSM Crypto Auditor) are deliberately not
  consumers: they can see that a key exists, not use it. Same for `get`+`list` access policies.
- The management plane is a different endpoint and a different token audience, so `auth: token` now
  takes `arm_token_env` alongside `token_env`. With `auth: default` the credential chain handles it.
- `used_by` is filled at the **vault** scope, because that is where Azure authorizes. AWS and GCP are
  per key; pretending Azure is too would invent precision the platform does not have.
- Optional Microsoft Graph name resolution (`resolve_principal_names`), off by default because
  `Directory.Read.All` is a much larger permission than reading an inventory. Without it, principals
  are reported as object ids.
- A 403 anywhere in this path is logged and tolerated — no consumer information is worse than no
  inventory.

**SPDX SBOMs for linking**

- `applications: - sbom: foo.spdx.json` now works for SPDX 2.2 and 2.3 JSON alongside CycloneDX.
  Identity comes from the package the document **DESCRIBES** — not the document name (usually the
  file) and not the first package (usually a dependency). Falls back to the 2.2 `documentDescribes`
  shorthand, then to the single package when there is exactly one.
- purl from the `externalRefs` entry with `referenceType: purl`; owner from `supplier`, else
  `originator`, unwrapping `"Organization: ACME (a@b)"` to `ACME` and ignoring `NOASSERTION`.
- `Application.sbom_format` records which reader ran. A test pins that both formats link an
  application to exactly the same assets — the format must never change the answer.
- Unreadable SBOMs now say what to do: XML and SPDX tag-value point at `syft convert`.
- The demo's third application ships an SPDX SBOM, so `make demo` exercises both readers.

## 0.4.0 — 2026-09-03

**Alerting on change, not just on state.** The diff existed as a CLI command and an exit code and
exported no metrics, so "a key became exportable an hour ago" could not fire anything. Suggested by
[Jitendra Bhargude](https://www.linkedin.com/in/jitendrabhargude/), who pointed out that diff mode without alerts is half a
feature.

- `keycensus/changes.py` — every raw field change is classified into a **kind** with an **urgency**
  (`page` / `digest` / `ignore`). 30 kinds; 12 page by default. Weakening is judged with the same
  strength model the findings use, so RSA-3072 → RSA-2048 pages and RSA-2048 → RSA-4096 does not, and
  a key that was already `destroyed` disappearing is a digest rather than a page.
- `keycensus changes` — `--kinds` prints the vocabulary and its default urgency; two inventory files
  print the classified diff, with the *reason* each page-worthy change matters.
- **Metrics**: `keycensus_change_total{kind,urgency,source}`, `keycensus_changes_last_scan{kind,urgency}`,
  `keycensus_last_change_timestamp_seconds`, `keycensus_diffs_total`. `serve` diffs every rescan
  against the previous one and publishes `/diff.json` and `/changes.json` beside the report.
- **Alert rules**: six new rules in `prometheus/alerts/keycensus.rules.yml` — a catch-all on
  `urgency="page"`, dedicated pages for a vanished key / a key that became exportable / crypto that
  weakened / rotation being switched off, a digest rule that never pages, and
  `KeycensusNoChangeDetectionRunning` for when the diff itself stops running.
- **Webhooks** (`keycensus/notify.py`) for teams without Prometheus: `generic`, `slack` and `teams`
  payloads, `on: page|any|never`. The URL comes from the environment and an inline `webhook_url:` is
  rejected — a webhook URL is a credential. A delivery failure never changes the exit code.
- `changes.urgency` in the config re-maps any kind; an unknown kind is a config error, not a silent
  no-op, so a typo cannot quietly disable an alert.
- `--fail-on-page` on `scan` and `diff`: **exit 5** when the estate got worse. Ignores the churn of
  new keys and rotations that `--fail-on-change` (exit 4) catches.
- Docs: [docs/ALERTING.md](docs/ALERTING.md), with a short opinion on what should page and what
  should not.


## [0.3.0] - 2026-09-02

### Added
- SBOM <-> CBOM linking (`docs/LINKING.md`): `applications:` in the config, each optionally backed by a
  CycloneDX SBOM, with selectors (`source`, `name`, `tag`, `principal`, `kind`, ...) and automatic matching
  against inferred consumers. Collectors now report who may use each key (`asset.used_by`): AWS KMS grants and
  key-policy principals, Google Cloud KMS IAM bindings, Vault ACL policies on transit paths, CipherTrust
  application/owner. Outputs: `application` components + `dependsOn` in the CBOM, an Applications table and
  *Used by* column in the HTML report, `applications`/`used_by` in JSON and CSV, `keycensus_application_*`
  metrics, diff-mode awareness, and an `unlinked-asset` finding for orphan keys. New `keycensus link` command
  re-links a saved scan with new SBOMs without rescanning.
- Live integration tests for Azure Key Vault and Google Cloud KMS (`tests/integration/`, skipped without
  credentials), fixture bootstrap/teardown scripts, and an OIDC-only workflow gated on repository variables.
- Demo: two SBOMs, KMS grants and Vault policies so the compose stack shows linking end to end.

### Changed
- `Inventory.from_dict` / `CryptoAsset.from_dict` round-trip `inventory.json` (used by `link`).

## [0.2.0] - 2026-09-02

### Added
- Collectors: `azure-keyvault` (Azure Key Vault + Managed HSM, keys and certificates, rotation policy),
  `gcp-kms` (Google Cloud KMS, all locations, protection levels, version states), `ciphertrust` (Thales
  CipherTrust Manager REST: JWT login, `vault/keys2`, usage mask, lifecycle states) and `keysafe5` (Entrust
  KeySafe 5 REST: Security World keys, protection method, HSM ESNs, tolerant field mapping).
  Optional extras `keycensus[azure]` (azure-identity) and `keycensus[gcp]` (google-auth); token auth works without them.
- Diff mode: `keycensus diff BEFORE AFTER` (text / markdown / json, `--fail-on-new`, `--fail-on-change`) and
  `keycensus scan --baseline previous/inventory.json` writing `diff.json` + `diff.md` (exit 3 with `--fail-on-new`).
- `keycensus upload dtrack`: push the CBOM to OWASP Dependency-Track (`PUT /api/v1/bom`, auto-create, parent
  project, wait for processing, prints the project URL).
- Helm chart `helm/keycensus`: serve Deployment (Service, optional ServiceMonitor / Ingress) and/or scan CronJob
  with a persistent baseline, diff, fail gates and Dependency-Track upload; secrets via `existingSecret`.

### Changed
- `keycensus scan` exit codes: 1 findings at/above `--fail-on`, 2 a source failed, 3 new findings at/above
  `--fail-on-new` (with `--baseline`). Lower codes win when several apply.

## [0.1.0] - 2026-09-02

### Added
- Collectors: PKCS#11 (any HSM), HashiCorp Vault (Transit + PKI), AWS KMS, Voltage SecureData
  export (JSON/CSV, file or URL, field mapping), PEM/DER files, live TLS endpoints.
- Policy engine with 21 rules covering weak algorithms/sizes, cryptoperiods, rotation, certificate
  expiry, key storage, TLS hygiene and post-quantum readiness; YAML-tunable thresholds and severities.
- Control mapping to PCI DSS v4.0.1 (3.5.1, 3.6.1, 3.6.1.1, 3.7.1/3/4/5, 4.2.1, 12.3.3),
  NIST SP 800-57, SP 800-131A, IR 8547, FIPS 140-3.
- Outputs: CycloneDX 1.6 CBOM (schema-validated), self-contained HTML report, JSON, CSV,
  Prometheus metrics via `keycensus serve`.
- Demo stack: real Vault, SoftHSM, moto KMS, mock Voltage, imperfect demo certs; optional
  Prometheus + Grafana profile with alert rules and dashboard.
- CI: lint, tests on 3.11/3.12 with SoftHSM, promtool, compose smoke test, GHCR publish.
