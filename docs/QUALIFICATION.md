# Qualification

How far each part of keycensus has been tested, against what, and what it is known not to do. Stages are
defined in [ROADMAP.md](ROADMAP.md#stages). Nothing here is field-validated yet: if you run keycensus
against a real estate, an issue saying which collectors worked is the most useful report you can send.

Last updated for 0.44.0. Every row runs in CI on every push unless it says otherwise.

## Collectors

| Collector | Tested against | Stage | Coverage reported | Known limits |
|---|---|---|---|---|
| `pkcs11` | SoftHSM2 (a real PKCS#11 library), in the tests and in the docker compose smoke test | integration-tested | tokens, objects | Not yet run on Luna, nShield or CloudHSM. Vendor-specific attributes are not read. |
| `vault` | Mocked HTTP in the unit tests; a real Vault 1.18 (Transit, PKI) in the docker compose smoke test | integration-tested | mounts, items; denied ACL policy reads | Coverage is mock-tested; the compose test checks a denied PKI mount with a narrowed policy. |
| `aws-kms` | moto, the AWS emulator: KMS, STS, Organizations | integration-tested (emulator) | accounts, regions, keys; denied optional permissions | Never run against a real organization. |
| `azure-keyvault` | Recorded REST and ARM responses | implemented | subscriptions, vaults; denied optional permissions | A live OIDC harness exists ([INTEGRATION-TESTS.md](INTEGRATION-TESTS.md)) and has not run yet. RBAC consumers are mock-tested only. |
| `gcp-kms` | Recorded REST responses | implemented | projects, locations; denied getIamPolicy | Same live harness, not run yet. |
| `ciphertrust` | A mock written from Thales' API reference | implemented | keys (listing) | Field names unconfirmed on a real appliance; remappable. |
| `keysafe5` | The bundled mock | implemented | keys (listing) | Same as CipherTrust. |
| `atalla` | CI: the atalla-hsm-toolkit's mock HSM, three units, an AKB inventory made with command 10, a unit on the wrong MFK, a pending MFK. Unit tests: a fake host port, TLS, a unit that does not answer, ceremony mismatch, failed self test | implemented | hsms, inventory | The mock is the only HSM it has met. Reply layouts of `9A` and the AKB header are the toolkit's reading of public material. |
| `f5-bigip` | Responses in the shape of F5's iControl REST reference: certificates, keys (normal and FIPS), client SSL profiles with `certKeyChain` and the older fields, virtual servers in two partitions, paging, a refused login, refused profiles | implemented | certificates, keys (listings); denied profile and virtual server reads | Not yet run against a live BIG-IP. |
| `netscaler` | Responses in the shape of the NITRO reference: pairs with file, FIPS and HSM keys, bindings, certificate files in PEM and DER, the read-only policy's refusals | implemented | certkeys; denied bindings and `show system file` | Not yet run against a live appliance. Default admin partition only. |
| `voltage` | JSON and CSV exports | implemented | complete or failed | Voltage has no public inventory API. |
| `adcs` | An in-memory LDAP directory with real attribute names and encodings; CSVs shaped like `certutil -view` | implemented | directory, exports | Not run against a live forest or CA. `certutil` headers are localised. |
| `files` / `pem` | Files made by `openssl`, `keytool` (JKS, JCEKS, PKCS#12) and `ssh-keygen`; SSH fingerprints compared with `ssh-keygen -l`; WireGuard files written by hand in the `wg-quick` format; OpenVPN 2.6.19 profiles, server configurations and static keys (`--genkey secret`, `tls-crypt-v2`), the same files then used for a connection; OpenPGP exports, keyrings, keyboxes and exported secret keys (with and without a passphrase) made by GnuPG, as in NCCoE SP 1800-38B's tests C.3 and C.4 | integration-tested | paths, files | PKCS#12 contents need the password. |
| `tls` | OpenSSL 3.5 and Go 1.24 TLS servers; OpenLDAP `slapd` for StartTLS; for `probe_quic`, the aioquic server with and without X25519MLKEM768 and with Retry, in CI, and the Initial keys against RFC 9001 appendix A; for `probe_http`, an HTTPS server answering HEAD with its Server header | integration-tested | complete or failed | Live internet endpoints are not part of CI (the CI network intercepts TLS). QUIC not yet run against nginx, Caddy or a CDN. |
| `ssh` | OpenSSH 9.6 | integration-tested | complete or failed | |
| `ike` | strongSwan 6.0.4 with and without ML-KEM (RFC 9370), weak proposals, ports 500 and 4500, cookies; a fake gateway in CI | integration-tested | complete or failed | UDP cannot tell a filtered port from a closed one. |
| `dtls` | CI: OpenSSL 4.1.0 built from the release tarball (DTLS 1.3 with X25519MLKEM768 and with classical groups only, HelloRetryRequest cookies) and OpenSSL 3.0 (DTLS 1.2 with HelloVerifyRequest cookies, DTLS 1.0 at `@SECLEVEL=0`), each probe on a fresh server; the probes recorded with tcpdump and read back by `capture` and Zeek 9.0.2. Unit tests replay those servers' recorded flights | integration-tested | complete or failed | Not yet run against a VoIP gateway, an OpenConnect or AnyConnect concentrator, or a CoAP device. DTLS Connection IDs (RFC 9146) are not offered. |
| `opcua` | The asyncua 3.0 server with None, Basic128Rsa15, Basic256, Basic256Sha256 and Aes256_Sha256_RsaPss endpoints, in CI; a fake server for ECC policies, chunked responses and ERR messages | integration-tested | complete or failed | Not yet run against a PLC or a vendor server (open62541, Unified Automation, Kepware); ECC policies only against the fake server. |
| `network` | Local TLS, SSH and LDAP servers | integration-tested | complete or failed | A host that does not answer is not a gap: discovery cannot know it should have answered. |
| `git` | Real repositories built in CI: GnuPG RSA and Ed25519 signatures, a SHA-1 signature, signed and lightweight tags; SSH (Ed25519 and the ML-DSA hybrid) and X.509 (CMS, gitsign-style) signatures in their wire formats; allowed-signers files | integration-tested | repositories | Not yet run against signatures made by ssh-keygen and gitsign themselves. |
| `github`, `gitlab` | Recorded API shapes with `responses`: an organization, a GitLab instance with and without an administrator's token, denied repositories and settings; real SSH keys, the hybrid and experimental post-quantum SSH keys, and generated OpenPGP packets | implemented | users, repositories, projects | Not yet run against a live GitHub organization or GitLab instance. |
| `ct` | Cert Spotter live (once, by hand; CI replays the real response); crt.sh from recorded shapes | integration-tested (Cert Spotter), implemented (crt.sh) | domains | crt.sh is often slow or erroring. |
| `kubernetes` | The official Python client against a local server answering in the API's shapes; CI: kind with cert-manager 1.21 and namespaced RBAC | integration-tested | namespaces, cert-manager; denied pods, ingresses and ClusterIssuers | Not run against a managed cluster (EKS, AKS, GKE) or OpenShift yet. |
| `dependencies` | Lockfiles and a CycloneDX SBOM written in each format by hand in CI: npm v3, Yarn classic and Berry, pnpm 9, Poetry, requirements, Pipfile, Gradle, a POM with properties, go.mod, NuGet lock and csproj, Cargo | implemented | files | Not yet run against a large real monorepo. The package list is hand-kept and short. |
| `cbom` | The CBOM CBOMkit-theia (PQCA, pinned commit, built in CI) writes for a folder of keys and certificates made with OpenSSL, compared with the `files` source on the same folder: every certificate's algorithm, size, curve, signature hash and public key, every private key's algorithm, and the same identities. Unit tests: CBOMkit-theia output (CycloneDX 1.7), keycensus's own CBOM 1.6 and 1.7 read back field by field, and CBOMs in the 1.6 `*Ref` shape, with `securedBy`, a hybrid combiner, code findings and TLS groups | integration-tested |
| `capture` | CI: traffic recorded with tcpdump on loopback from OpenSSL 3.0 (TLS 1.3, TLS 1.2 only, TLS 1.0 with RSA key transport), OpenSSH 9.6 (`ssh-keyscan`) and aioquic (HTTP/3), read from the pcap and from the logs Zeek 9.0.2 writes of it, in TSV and JSON; OpenVPN 2.6 (no control channel protection, `tls-crypt`, TCP), wireguard-go, an HTTP login and an SNMP v2c request recorded live between two network namespaces, checked against OpenVPN's own log. Unit tests: recordings of OpenVPN with `tls-auth` (SHA-1, SHA-256), `tls-crypt-v2` and `tls-groups secp384r1`, and of http.server, pyftpdlib, aiosmtpd (with and without STARTTLS), BusyBox telnetd, OpenLDAP slapd (password bind, anonymous search, StartTLS), net-snmp (v2c and v3) and pymodbus; DNP3 sessions with and without Secure Authentication v5 built frame by frame to IEEE 1815-2012 (link CRCs checked against the CRC-16/DNP check value and a real link status frame), with each MAC algorithm, key wrap and key change method code from a Secure Authentication implementation's tables; and, live in CI, three outstations and a master built on cB-Sigma/dnp3 (pinned commit): no Secure Authentication, SAv5 with HMAC-SHA-256 and AES-256 key wrap, and SAv5 with HMAC-SHA-1, AES-128 and aggressive mode, recorded with tcpdump and each read as configured; OpenSSL 3.5 handshakes with X25519MLKEM768, aioquic QUIC connections, a HelloRetryRequest, pcapng, VLAN, Linux cooked capture, IPv6, gzip, reordered and retransmitted segments, a capture that starts mid-connection, older Zeek logs that link certificates by file ID | integration-tested | files | Not yet run on a large real capture. IP fragments and connections whose start was not recorded are skipped. TLS 1.3 certificates are encrypted, so only the `tls` source sees them. |
| `crypto-libs` | This host's libcrypto (OpenSSL 3.0.13), libgnutls (3.8.3), libnss3 (3.98), libmbedcrypto (2.28.8), Node.js and Python builds that embed OpenSSL 3.5, and Go programs from 1.22 to 1.26, checked by hand; CI uses synthetic ELF files, a `docker image save` tar and an OCI layout with a whiteout | implemented | paths, images | Version strings only: a library built without its banner, or stripped of it, is not seen. BoringSSL has no version. Distribution backports are not read. |
| `keychain` | Recorded `security find-certificate -Z -p` and `find-identity` output | implemented | keychains | Not yet run on a Mac in CI. Secure Enclave keys are not told apart from software keys. |
| `windows-certstore` | Recorded output of the shipped PowerShell script, in UTF-8 and UTF-16 | implemented | stores, keys | Not yet run on Windows in CI. Only RSA and ECDSA keys are asked for their provider. |
| `code` | A sample repository that compiles with javac, go, node, gcc and python; two open-source JWT libraries (node-jsonwebtoken, jjwt) | integration-tested | complete or failed | Follows constants and one level of wrappers and skips strings and comments; follows a local variable within one function; precision and recall on 24 open-source repositories and on a labelled corpus are in [CODE-ANALYSIS.md](CODE-ANALYSIS.md). Does not follow values through fields, maps or reflection; reads the working tree, not git history. |

"Complete or failed" means the collector does not break its scope down. Its assets are still carried
forward if it fails, because a failed source never removes anything.

## NCCoE SP 1800-38B lab tests

NIST's NCCoE describes eight functional tests for cryptographic discovery tools in SP 1800-38B (preliminary
draft, December 2023, Appendix C). keycensus runs each one in CI, with the guide's data where it is public
and data made the way the guide describes where it is not. `tests/test_nccoe_lab.py` holds them; with
`KEYCENSUS_REQUIRE_LAB_TOOLS=1`, as in CI, a missing tool fails the test instead of skipping it.

| Test | What the guide asks | What keycensus runs | Where | Result |
|---|---|---|---|---|
| C.1 | TLS 1.2 traffic replayed onto a monitored segment; the tool reports the quantum-vulnerable key exchange and authentication | Real OpenSSL TLS 1.2 handshakes with ECDHE (RSA and ECDSA certificates), DHE (ffdhe2048) and RSA key transport, written to a pcap and read by the `capture` source. Live traffic recorded with tcpdump, and Zeek's logs of it, in the `capture` CI job | Ubuntu, Windows; tcpdump and Zeek 9.0.2 on Ubuntu | Every key exchange (x25519, ffdhe2048, RSA) gets `quantum-vulnerable-key-exchange`; every certificate (RSA, ECDSA) and the server's signature scheme are reported |
| C.2 | SSH 2.0 traffic replayed; the tool reports vulnerable key exchange methods, by their RFC 9142 names | One recorded session per RFC 9142 method (22 names, GSS-API included) and the two hybrids; OpenSSH 9.6 itself in the `capture` job | Ubuntu, Windows | Every RFC 9142 method is quantum-vulnerable and reported by name; the SHA-1 ones, `ecmqv-sha2` and `rsa1024-sha1` also get `ssh-weak-algorithm`; `mlkem768x25519-sha256` and `sntrup761x25519-sha512` are hybrid |
| C.3, C.4 | Keystores for the Table 3 algorithms, on Windows and on Ubuntu: PKCS#12 and PKCS#1 and PKCS#8 (OpenSSL), Java keystores (keytool), OpenSSH (ssh-keygen), OpenPGP (gpg) | 28 keystores and key files made by those tools at test time (and the `.pub` files ssh-keygen writes): RSA 2048 and 3072, DSA 2048, ECDSA P-256 and P-384, Ed25519, Ed448, X25519, X448 and DH (ffdhe2048) as PKCS#8 (PEM, DER, encrypted); PKCS#1 private and public; X.509 (PEM, DER); PKCS#12 with RSA, ECDSA and Ed25519; a JKS with RSA, EC, DSA and Ed25519 entries; OpenSSH RSA, ECDSA, Ed25519 and a passphrase-protected key; OpenPGP RSA, Ed25519 and P-256, public and secret | Ubuntu (OpenSSL 3.0, OpenJDK, OpenSSH 9.6, GnuPG 2.4); Windows (Git for Windows' OpenSSL, OpenSSH and GnuPG, the runner's JDK) | Every file is found, with the algorithm and size; every key and certificate is quantum-vulnerable and has a finding |
| C.5 | Executables on a Windows 11 client (Chrome, Java, VLC, OpenVPN, GRR, Slack) | The `crypto-libs` source on the OpenSSL DLLs that Git for Windows and Python ship on the runner | Windows | OpenSSL found with its version. Not the guide's application set: Chrome's BoringSSL has no version to report, and Java uses its own JCA providers, not a native library |
| C.6 | Executables on an Ubuntu 22.04 server image | `crypto-libs` on the runner's libcrypto, libssl, GnuTLS and NSS and the `openssl` binary | Ubuntu 24.04 | OpenSSL found with the version its own CLI reports |
| C.7 | Source code with RSA encryption and ECDSA signing (`KeyPairGenerator`, `KeyFactory`, `Signature`, `SignatureException`), scanned by an IDE plug-in | The same code in `tests/fixtures/nccoe/java`, compiled with `javac` when present, scanned by the `code` source from the command line | Ubuntu, Windows | Every `getInstance` call is found at its file and line (RSA and EC); the `SignatureException` handler is not a crypto call and is not reported. keycensus has no IDE plug-in |
| C.8 | The same code in a repository; a pull request with a "hello world" change is scanned automatically | The dataset in a git repository, scanned on `main`, then a branch with the "hello world" change and one that adds an RSA key pair, each through `--baseline` and `--fail-on-quantum-increase` | Ubuntu, Windows | SARIF reports every call at its file and line; the "hello world" change passes the gate, the RSA change fails it with the new line in `review.md` |

Running the set found three gaps, fixed in the same release: the `files` source read a finite-field DH key as
`unknown` and X448 keys had no quantum class; an OpenSSH key with a name other than the standard `id_<type>`
was not read; and the `code` source did not report `KeyFactory`.

## Server features

| Feature | Tested against | Stage |
|---|---|---|
| OIDC sign-in and machine JWTs | CI: an in-process identity provider that signs real JWTs and tampers with nonce and userinfo. Once by hand during 0.9.0: `oidc-provider` (a certified OpenID provider) for browser login, userinfo, logout, a refused user and client credentials | integration-tested (by hand) |
| RFC 3161 timestamps | CI: `openssl ts -reply` as the TSA and `openssl ts -verify` as an independent check. Once by hand: FreeTSA and DigiCert's public TSAs | integration-tested |
| Signed scan manifests | Unit tests: tampered files, wrong keys, moved timestamps | implemented |
| Hash-chained audit log | Unit tests: edited and deleted lines, HMAC, continuation after rotation | implemented |
| Change alerts and webhooks | Unit tests; the Prometheus alert rules are checked with `promtool` in CI | implemented |
| CycloneDX 1.6 and 1.7 output | CI: both versions validated against the official schemas; every 1.7 `algorithmFamily` checked against the Cryptography Registry and every name against its family's patterns; RSA padding read from code that compiles with javac, go and node, and from AWS KMS under moto; CI: read back by Dependency-Track 5.1.2 | integration-tested |
| `keycensus doctor` | Unit tests for every collector's scopes and optional permissions; the shipped AWS policy run under moto's IAM evaluation, whole and with permissions removed; a test that every grant a remedy names appears in the `deploy/` file it points to. CI: doctor against the compose demo, and against a narrowed Vault policy | integration-tested |
| Dependency-Track upload | CI: a linked CBOM (CycloneDX 1.6 and 1.7) uploaded with `keycensus upload dtrack` into Dependency-Track 5.1.2, exported back and compared; Dependency-Track 4.14.6 checked to refuse it | integration-tested |
| Asset identity and relationships | Unit tests on real certificates, keys and a CA chain made with `cryptography` and read by the `pem` collector, and on OpenSSH key pairs made by `ssh-keygen`; JWK and Vault Transit public keys checked against the same key's fingerprint; both CycloneDX versions validated with merged components | implemented |
| Observed use from audit logs | CI: a real Vault 1.18 file audit device in the compose smoke test, with Transit calls from two tokens, one refused. Recorded samples in the documented formats: a CloudTrail S3 object (plain and gzipped), Vault file audit device lines, Key Vault `AuditEvent` records, `gcloud logging read` output; matching, authorisation, window and every output checked | integration-tested (Vault), implemented (CloudTrail, Key Vault, Cloud Audit Logs) |
| SARIF output | Validated against the OASIS SARIF 2.1.0 schema; code findings from the sample repository checked for file, line and relative paths; fingerprints compared across runs | implemented |
| `keycensus init` | Unit tests: interactive and non-interactive runs, every source type's generated block loaded by the config loader, secrets only as `*_env`, detection from the environment, missing extras | implemented |
| Packages and binaries | The release workflow on every tag: the wheel in a clean venv, and PyInstaller binaries on Linux (Debian 12) and macOS 15 run with an empty environment through `init`, a scan and every output; trusted publishing to PyPI. First full run: v0.22.0 | integration-tested (PyPI, binaries), implemented (Homebrew tap) |
| P-256 CA distrust (Windows, Chrome, Edge, Firefox, Apple) | Unit tests with certificates built to chain to listed CAs, to a P-256 root through a P-384 intermediate, to a new P-256 CA under a Chrome-trusted CA, and through private P-256 hierarchies; lists where each root program trusts a different set of CAs (a Windows-only P-256 root, a P-256 intermediate under an RSA root, a P-256 intermediate under a P-256 root); a P-256 root in a Windows root store, public and private; a local TLS server sending a P-256 intermediate, read on Python 3.13; the list builder run against a synthetic CCADB; the list cross-checked at build time against ctlogs.dev's independent count (every key both sources have agrees) | implemented |
| Vault AppRole for credentials | CI: Vault 1.18 in the compose test, AppRole with a response-wrapped secret ID, a source whose token is read from KV v2; a reused wrapping token. Unit tests: login from files and variables, a custom mount, unwrap once for every later login, re-login at lease end and after a 403, a rotated Vault Agent token file, config validation | integration-tested |
| Private key copies and file exposure | CI: keys made by openssl and ssh-keygen on real files, one key in three places across two sources, a 0644 key under 0755 directories, keys with no passphrase in a git working tree and a home directory. Unit tests: encrypted and locked copies that cannot be matched, a copy outside an HSM, a 0644 file in a 0700 directory, SSH keys with and without a passphrase, keys from other collectors left alone | integration-tested |
| Offline scans | CI: `scan --offline` in a network namespace with no interfaces, under strace: no connect or send on an IP socket; the same trace catches a TLS scan's connection attempt. Unit tests: which sources and secret references are refused, the socket guard for TCP, UDP and DNS, local sockets still working | integration-tested |
| Path redaction | CI and unit tests: no path left in JSON, CBOM, CSV, HTML or SARIF (including `file://` and relative URIs, a path with `&`), the same surrogates on a second scan, a redacted inventory used as the baseline, the HMAC key, the map file | implemented |
| Ed25519 and ML-DSA-65 scan signatures | CI: both signatures verified with `--require-ml-dsa` after the offline scan. Unit tests: a wrong or missing ML-DSA-65 signature fails, an Ed25519-only public key verifies and says what it skipped, ML-DSA-65-only keys, keys and manifests from before 0.24 | implemented |
| Triage plans | Unit tests on a built inventory: owners from applications and CODEOWNERS, blast radius, due dates from severity, expiry, Chrome and the PQC dates, the same plans twice, the MCP tool | implemented |
| Who can fix it | Unit tests: OS trust-store paths, local anchors, JDK cacerts and certifi bundles, public and private CA certificates, AWS-managed keys; the summary, report, triage and MCP filters | implemented |
| PCI DSS scope | Unit tests and a CLI scan with tagged and untagged sources: both tables, untagged endpoints counted, the scope marked not complete | implemented |
| Owners from the CMDB | Unit tests on a ServiceNow-shaped CSV and a table-API JSON export with display values: hostname, account and tag matches, an ambiguous asset left unlinked | implemented |
| PQC migration order | Unit tests: Mosca at the default and a nearer Z, declared and assumed values, the 2030 flag, the CLI, report and MCP | implemented |
| Jira and ServiceNow tickets | Mocked HTTP in the shapes of the Jira Cloud and Server REST APIs and the ServiceNow Table API: dry run, create, no duplicates on a second run, close after a complete scan, hold after a partial one, a missing transition, the audit log. Not yet run against a live Jira or ServiceNow instance | implemented |
| CSV and OSCAL POA&M export | Unit tests: one row, risk and item per finding, stable UUIDs | implemented |
| `serve` end to end | The docker compose smoke test in CI: SoftHSM, Vault, the demo sources, `/inventory.json`, `/cbom.json`, `/metrics` | integration-tested |

## FIPS 140

keycensus does not decide whether a module is validated. A collector sets `fips_validated` when the vendor
documents the key store as FIPS-validated, and records `fips_evidence: {basis: vendor-documentation}`. A
FIPS standard and level appear in the CBOM only when you add the CMVP certificate to the source:

```yaml
- name: prod-hsm
  type: pkcs11
  module: /usr/lib/libCryptoki2_64.so
  fips_validated: true
  fips_evidence:
    standard: FIPS 140-3
    level: 3
    certificate: 4884                 # CMVP certificate number; the URL is filled in
    module: Example HSM model 7
    version: firmware 7.8.4
    status: active
```

Without a certificate number, `certificationLevel` is `unknown`, and a shared algorithm component used by
assets with different evidence gets no level at all.
