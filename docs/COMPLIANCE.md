# Compliance mapping

keycensus produces **evidence**, not a verdict. Control text below is paraphrased; read the
standard. Not QSA or legal advice.

## PCI DSS v4.0.1

| Requirement | What it asks (paraphrased) | keycensus evidence |
|---|---|---|
| **3.5.1** | Stored PAN rendered unreadable with strong cryptography | `weak-algorithm`, `weak-key-size` findings on keys tagged for PAN protection |
| **3.6.1** | Procedures protect keys used to protect stored account data | `key-exportable`, `key-software-backed`; `hardwareBacked` / `securedBy` per key in the CBOM |
| **3.6.1.2** | Secret and private keys stored encrypted, in a secure cryptographic device, or as components | `private-key-no-passphrase`, `private-key-world-readable` |
| **3.6.1.3** | Access to cleartext keys restricted to the fewest custodians | `private-key-world-readable` |
| **3.6.1.4** | Keys stored in the fewest possible locations | `private-key-copied` |
| **3.6.1.1** *(service providers)* | Documented cryptographic architecture: algorithms, protocols, keys, expiry, HSM usage | The CBOM **is** this document; `no-creation-date` flags the gaps |
| **3.7.1** | Strong key generation | `weak-key-size`; `adcs-template-weak-key-size` for AD CS templates that still allow weak keys |
| **3.7.3** | Secure key storage | `key-exportable`, `key-software-backed` |
| **3.7.4** | Key changes at the end of the cryptoperiod | `rotation-overdue`, `rotation-disabled`; the policy file documents the cryptoperiods |
| **3.7.5** | Retire/replace weakened or compromised keys | `weak-algorithm`, `deprecated-signature-hash`, `key-not-active` |
| **4.2.1** | Strong cryptography for PAN in transit; only trusted keys/certs | `tls-*` findings, `cert-expired`, `cert-expiring-*`, `cert-self-signed`; with the `adcs` collector, every certificate an internal CA has issued, not only the ones found on disk or on a port |
| **4.2.1.1** | Inventory of the trusted keys and certificates that protect PAN in transit, kept current | The certificate and key assets in the CBOM, with issuer, expiry and where each was found (`tls`, `network`, `f5-bigip`, `netscaler`, `kubernetes`, `adcs`, `files`); `ct-unexpected-issuer` finds public certificates nobody recorded. keycensus does not know which endpoints carry PAN: tag those sources, endpoints and applications with `pci_scope` and the report lists the 4.2.1.1 inventory by itself, counting what nobody tagged ([PCI-SCOPE.md](PCI-SCOPE.md)) |
| **12.3.3** | Inventory of cipher suites and protocols in use, reviewed ≥ annually, with a plan for deprecated ones | The CBOM + `quantum-*`, `tls-*`, `ssh-*` and key exchange findings; the `network` collector finds the endpoints nobody listed; `crypto-libs` adds the TLS libraries programs carry and whether they can move to post-quantum key exchange; run it on a schedule and keep the outputs. With `pci_scope` tags, the report lists the protocols, cipher suites and algorithms in use in scope ([PCI-SCOPE.md](PCI-SCOPE.md)) |
| **12.3.4** | Hardware and software technologies in use reviewed at least annually, including whether the vendor still supports them | `crypto-library-end-of-support` names each OpenSSL past its upstream end of support, and where it is (6.3.3 too: no more security fixes) |

**How to present it to an assessor:** a dated `cbom.json` + `report.html` from a scheduled scan (its
"Post-quantum readiness" section is the answer to "how much is left, and by when"),
the policy YAML (your cryptoperiods and thresholds), and the ticket trail for the findings. With
`signing:` on, hand over the scan folder and the public key: `keycensus verify out --public-key ...`
shows nothing was edited after the scan. With `signing.timestamp` on, a Time Stamping Authority vouches
for when it was signed (`--tsa-ca-file`), which is what an annual 12.3.3 review date needs. With `audit:` on, the audit log shows every scan that ran,
when the config or policy changed, and who read the inventory.
`keycensus scan --fail-on high` in a pipeline gives you the "we would have caught it" evidence.

## NIST

| Document | Relevance | keycensus |
|---|---|---|
| SP 800-57 Part 1 Rev. 5 | Security strengths (Table 2) and cryptoperiod guidance (Table 1) | `classicalSecurityLevel` in the CBOM; default cryptoperiods |
| SP 800-131A Rev. 2 | Algorithm/key-length transitions: 3DES disallowed after 2023, SHA-1 signatures disallowed, < 112-bit keys disallowed | `weak-algorithm`, `weak-key-size`, `deprecated-signature-hash`, `adcs-template-weak-key-size` |
| IR 8547 (final, Oct 2026), with NIST's dates of 30 December 2026 | PQC transition: P-256, Ed25519 and other curves under 384 bits disallowed after 2027, RSA and larger curves after 2032; SHA-1 disallowed in FIPS modules after 2030; AES and SHA-2 stay; ML-KEM-768 is the default; hybrids allowed but temporary | `quantum-vulnerable(-encryption)`, `deprecated-signature-hash`, `quantum-vulnerable-key-exchange` and `hybrid-key-exchange` for TLS / SSH endpoints; `nistQuantumSecurityLevel` in the CBOM; the PQC readiness bar in the report. See [PQC-TIMELINE.md](PQC-TIMELINE.md) |
| FIPS 140-3 | Validated modules | `fipsValidated` / `certificationLevel` where the source tells us (AWS KMS, or your `fips_validated: true` on a PKCS#11 source) |
| FIPS 203 / 204 / 205 | ML-KEM, ML-DSA, SLH-DSA | Recognised as `quantum-safe`; Vault `ml-dsa-*` and KMS `ML_DSA_*` specs are mapped |
| SP 800-218 (SSDF) v1.1 | Secure software development practices. NCCoE SP 1800-38B maps cryptographic discovery in code to PS.3.2, PW.6.1, PW.7.2 and RV.1.2 | Findings on what the `code` source finds cite PW.7.2 and RV.1.2; commit signing findings cite PS.1.1. The CBOM, kept with each release, is the provenance record PS.3.2 asks for |
| SP 1800-38B (preliminary draft, Dec 2023) | NCCoE *Quantum Readiness: Cryptographic Discovery*: discovery in code and CI, on hosts, and in network protocols; a common SARIF output format; risk prioritisation methods | All three discovery areas are covered (see the table below), and its eight functional tests (Appendix C) run in CI on Ubuntu and Windows ([QUALIFICATION.md](QUALIFICATION.md#nccoe-sp-1800-38b-lab-tests)). SARIF follows its output format ([SARIF.md](SARIF.md)). Its proposed CWE, "Use of a quantum-vulnerable algorithm" under CWE-327, has no number yet, so the GitLab report keeps CWE-327 |

### NCCoE SP 1800-38B discovery areas

| Use case in SP 1800-38B (section 3.2.2) | keycensus |
|---|---|
| Quantum-vulnerable crypto in code, binaries and dependencies in a CI/CD pipeline | `code` source, the merge request gate (`--fail-on-quantum-increase`), SARIF and the GitLab security report ([CI.md](CI.md)); `crypto-libs` for programs and images; `dependencies` for cryptography packages in lockfiles and SBOMs |
| In end-user and server assets and libraries (keystores, key files, executables) | `files`, `crypto-libs`, the macOS and Windows certificate stores; every keystore format its tests C.3 and C.4 use is read: PKCS#12, Java (JKS, JCEKS), PKCS#1, PKCS#8, OpenSSH and OpenPGP |
| In network protocols, by active scanning and from historical captures | Active: `tls` (with HTTP/3), `dtls`, `ssh`, `ike`, `opcua`, `network`. Passive: `capture`, from pcap and pcapng files and Zeek logs (TLS, SSH, IKEv2, QUIC, OpenVPN, WireGuard, and protocols with no encryption), the way its tests C.1 and C.2 replay captures. The application, operating system and device it lists for network discovery are CPE 2.3 names where the scan read the product ([CBOM.md](CBOM.md#cpe-names)) |

## US federal

| Document | Relevance | keycensus |
|---|---|---|
| Executive Order 14412 (22 Jun 2026) | High value assets and high-impact systems: post-quantum key establishment by 31 Dec 2030, post-quantum signatures by 31 Dec 2031; directs NIST and CISA to write CBOM guidance | `quantum-vulnerable-encryption` and `quantum-vulnerable-key-exchange` (the 2030 key-establishment deadline) and `quantum-vulnerable` (2031) cite `US-EO-14412`. Tag federal-scope sources (`tags: {fisma: high}`) and filter, because the order does not reach every system |
| Joint statement of ODNI, ONCD, NSA, CISA and NIST (30 Dec 2026) | Names what to move first: DSA, deprecated DH groups such as IKE 22, 23 and 24, and pairing-based cryptography at once; then P-256, Ed25519 and other small curves | `weak-algorithm` (DSA), `ike-weak-algorithm` and `pairing-based-crypto` cite `US-PQC-STATEMENT-2026`; `quantum-vulnerable` is medium for curves under 384 bits |
| NIST Cryptographic Transitions timelines (30 Dec 2026) | Replaces the dates in SP 800-131A and IR 8547 | Every finding that cites `NIST-IR-8547` gives the date for that algorithm and curve; the `nist-pqc` pack grades up on them ([PQC-TIMELINE.md](PQC-TIMELINE.md)) |

## Financial sector guidance

| Document | Relevance | keycensus |
|---|---|---|
| G7 Cyber Expert Group roadmap (Jan 2026) | Non-binding. Critical systems in 2030 to 2032, 2035 as a general target; starts with an inventory of cryptographic assets, protocols and third-party dependencies | The CBOM is that inventory; `used_by` and SBOM linking show the dependencies. No finding cites it, because it sets no requirement |

### New York DFS alert, 31 December 2026

The New York State Department of Financial Services sent an
[industry letter](https://www.dfs.ny.gov/industry_guidance/industry_letters/il20261231-Accelerated-Migration-of-Specific-Cryptographic-Algorithms-to-Post-Quantum-Cryptography)
to the firms it regulates. It says they should review the federal guidance of 30 December and take four steps, as
applicable. It sets no deadline of its own and names no section of its cybersecurity regulation.

| Step in the letter | What keycensus gives you |
|---|---|
| Reassess exposure: find DSA, the deprecated Diffie-Hellman groups, pairing-based cryptography and P-256, Ed25519 and similar curves, in systems third parties run for you too | `keycensus scan`, with the rules `weak-algorithm`, `ike-weak-algorithm`, `pairing-based-crypto` and `quantum-vulnerable`. For what a vendor runs and you cannot scan, [`vendors.yml`](BOARD.md#the-vendor-list) |
| Prioritize: internet-facing systems, high-value assets and nonpublic information first | "What to fix, step by step" in the report, and `keycensus pqc-plan` when applications are linked with their exposure and data classification |
| Revisit migration plans against NIST's new dates, with the readiness of third parties | The milestones in the report ([PQC-TIMELINE](PQC-TIMELINE.md)), and the two dates per vendor in `keycensus board` |
| Escalate material risks, challenges and resource needs to senior management and the board | [`keycensus board`](BOARD.md): one page, with what there is to decide |

## What keycensus does *not* do

- Prove keys are *used* for PAN — tag them (`tags: {pci: "true"}`) and filter.
- Check key custodian procedures, split knowledge, dual control (3.7.6–3.7.8) — process controls.
- Assess whether a cipher suite is acceptable *for your risk* — it flags the widely-deprecated ones.
- Replace a QSA.

## Tracking the work

An assessor asks for the inventory and also for evidence that problems are worked on. Three commands
produce it from the same scan:

| Need | Command | What it gives |
|---|---|---|
| A plan per problem | `keycensus triage` | owner, what uses the asset, due date and why, steps, and what a scan must show ([TRIAGE.md](TRIAGE.md)) |
| Tracked remediation | `keycensus tickets sync --apply` | one Jira or ServiceNow ticket per finding, closed only after a complete scan shows the fix ([TICKETS.md](TICKETS.md)) |
| A GRC record | `keycensus tickets export -f oscal` | an OSCAL 1.1.2 plan of action and milestones, one risk per finding with its controls and deadline; or `-f csv` |
| The 12.3.3 migration plan | `keycensus pqc-plan` | applications in post-quantum migration order, with the reasons ([PQC-TIMELINE.md](PQC-TIMELINE.md#migration-order)) |

Findings someone else must fix (trust-store roots, bundled CA files, public CAs' certificates) are kept
apart, with the reason, so the evidence shows what you own ([POLICY.md](POLICY.md#who-can-fix-it)).
