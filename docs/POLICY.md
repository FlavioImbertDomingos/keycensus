# Policy & rules

A policy is a versioned **pack**: a YAML file with cryptoperiods (how long a key may live), certificate
thresholds, and settings per rule, plus a version, an effective date, a review date and references.
keycensus ships three packs, `default`
([`keycensus/data/default-policy.yml`](../keycensus/data/default-policy.yml)), `nist-pqc`
([`keycensus/data/policies/nist-pqc.yml`](../keycensus/data/policies/nist-pqc.yml)) and `cnsa`
([`keycensus/data/policies/cnsa.yml`](../keycensus/data/policies/cnsa.yml)), and you can write your own.

```bash
keycensus policy show default                     # version, dates, references, every rule
keycensus policy show nist-pqc --as-of 2029-06-01 # severities on a future date
keycensus policy validate my-policy.yml           # unknown rules, bad severities and dates
keycensus policy diff default my-policy.yml       # what your pack changes, for review
keycensus scan -c config.yml --policy my-policy.yml   # or `policy: my-policy.yml` in the config
```

## Packs

A pack lists only what it changes. It is merged over the pack it `extends` (the built-in `default` unless
it says otherwise): `rules:` merges per rule, while `cryptoperiod_days:` and `certificate:` are replaced
wholesale when present (your numbers are the numbers).

```yaml
name: acme-crypto
version: "2027.1"            # bump on every change
effective: 2027-01-15        # the date this version applies from
review_by: 2027-07-15        # keycensus warns after this date
owner: crypto-governance@acme.example
extends: default             # or nist-pqc
references:
  - id: ACME-STD-12
    title: ACME Cryptographic Standard, section 12
    url: https://wiki.acme.example/crypto-standard
applies_to:                  # the whole pack; every key is optional
  exclude_source_types: [code]
rules:
  rotation-overdue:
    severity: high
    rationale: Keys protecting card data rotate yearly under ACME-STD-12.
  quantum-vulnerable-encryption:
    effective: 2027-04-01    # no findings before this date
    schedule:                # severity steps on dates
      - {from: 2028-01-01, severity: high}
    applies_to: {source_types: [pkcs11, aws-kms]}
    controls: [ACME-STD-12.4]          # replaces the rule's built-in controls
    references: [ACME-STD-12]          # added to the finding's references
  weak-hash: {enabled: false}
```

| Rule setting | Meaning |
|---|---|
| `enabled` | `false` switches the rule off. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `effective` | The rule raises nothing before this date. |
| `schedule` | Severity steps: from each `from:` date the rule uses that step's severity. |
| `curves_below_384` | A `severity`, and optionally a `schedule`, for curves under 384 bits (P-256, Ed25519, X25519), which NIST disallows five years before RSA and P-384. Only for `quantum-vulnerable`, `quantum-vulnerable-encryption` and `quantum-vulnerable-key-exchange`. If your pack sets the rule's own `severity` or `schedule` and not this, your setting covers these curves too. |
| `applies_to` | `kinds`, `sources`, `source_types`, `exclude_sources`, `exclude_source_types`. A pack-level `applies_to` limits every rule. |
| `controls` | The control ids the finding cites, replacing the built-in ones. |
| `references` | Extra reference ids added to the finding. |
| `rationale` | Why the setting is what it is. Shown by `policy show --json`, kept for reviewers. |

keycensus refuses a pack with an unknown rule id, an unknown setting, a severity that is not one of the
five, or a date it cannot read, and suggests the closest rule name. A typo in a rule name used to switch
nothing off without anyone noticing. A pack without a version still loads, with a warning: scans then
record only its digest.

### What a scan records

Every scan records the pack it used, in `inventory.json` under `policy_pack`: name, version, the
`name@version` reference, a SHA-256 digest of the merged pack, where it came from, the effective and
review dates, whether the review is overdue, the date the rules were evaluated on, and any dated changes
still to come. Every finding records `policy: name@version`. The CBOM carries `keycensus:policy` and
`keycensus:policyDigest`, the audit log records the pack with each `scan.start`, and `serve` exports
`keycensus_policy_info` and `keycensus_policy_review_overdue`.

The digest changes with any edit, so a pack changed without a version bump still shows up in
`keycensus diff` as a policy change.

Rules are evaluated on the scan's date: re-running an old pack on today's date can grade findings
differently if it has a `schedule:`. `policy show --as-of` shows what a pack does on any date.

### Built-in packs

| Pack | What it is |
|---|---|
| `default` | Conservative readings of PCI DSS v4.0.1, NIST SP 800-57 and NIST's transition timelines of 30 December 2026. Severities do not change with the date. |
| `nist-pqc` | `default`, with the quantum findings graded up on the dates NIST set on 30 December 2026. Curves under 384 bits (P-256, Ed25519, X25519): encryption and key exchange are high now and critical from 2028-01-01, signatures medium and then high. RSA, P-384 and larger: encryption and key exchange high from 2029-01-01 and critical from 2033-01-01, signatures medium and then high. |
| `cnsa` | `default` plus `cnsa-not-compliant`: every key, certificate, endpoint and algorithm in code graded against the NSA's CNSA 2.0 and CNSA 1.0 suites, by each kind of system's date ([below](#cnsa-20)). |

## Cryptoperiods

```yaml
cryptoperiod_days:
  default: 365
  by_algorithm: {AES: 365, ChaCha20: 365, HMAC: 365, RSA: 730, EC: 730, Ed25519: 730}
  by_purpose:  {wrap: 1095, sign: 730}     # purpose wins over algorithm
```

The rule compares `now - (last_rotated or created)` with the limit. NIST SP 800-57 Part 1 Rev. 5
Table 1 suggests ≤ 2 years for symmetric data-encryption keys and 1–3 years for signature keys;
many PCI programmes standardise on 1 year. Pick yours and write it down — the policy file *is*
the documented cryptoperiod PCI DSS 3.7.4 asks for.

## Rules

| Rule id | Triggers when | Default | Controls |
|---|---|---|---|
| `weak-algorithm` | algorithm ∈ {DES, 3DES, RC4, RC2, Blowfish, IDEA, CAST5} (keys, certificates, code), or DSA of any size unless the key only verifies | high | 3.5.1, 3.7.5, SP 800-131A, US joint statement |
| `pairing-based-crypto` | pairing-friendly curves (BLS12-381, BLS12-377, BN254) in code, or a dependency that exists for them (blst, py-ecc, gnark-crypto …) | high | US joint statement, 12.3.3, 12.3.4 |
| `weak-key-size` | RSA/DSA/DH < 2048, ECC < 224, AES/HMAC < 128 (keys, certificates, key generation in code) | high | 3.7.1, 3.5.1 |
| `deprecated-signature-hash` | certificate signed with MD5/SHA-1. Not a self-signed root: it is trusted for being in the trust store, and nothing checks its own signature | high | 4.2.1, 3.7.5, SP 800-131A, IR 8547 |
| `rotation-overdue` | active key older than its cryptoperiod | medium | 3.7.4, SP 800-57 |
| `rotation-disabled` | source supports auto-rotation and it's off | low | 3.7.4 |
| `no-creation-date` | key has no created/rotated timestamp | info | 12.3.3, 3.6.1.1 |
| `cert-expired` | notAfter in the past | critical | 4.2.1 |
| `ca-bundle-expired-root` | an expired self-signed root in a trust store or CA bundle that is someone else's to update (the operating system, a product, a Python package): clients ignore it | low | 4.2.1 |
| `cert-expiring-critical` | < `expiring_critical_days` (7) | high | 4.2.1 |
| `cert-expiring-soon` | < `expiring_soon_days` (30) | medium | 4.2.1 |
| `cert-self-signed` | subject == issuer (not Vault PKI roots) | info | 4.2.1 |
| `cert-long-validity` | end-entity validity > `max_validity_days`; CA certificates are exempt. The default follows the CA/B Forum limits for public TLS by issue date: 398 days, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15. keycensus cannot always tell a private CA from a public one, so give one number (`max_validity_days: 365`) if yours issues for longer | info | 3.7.4 |
| `key-exportable` | extractable / exportable / imported material. Not an SSH server's host key, which has to be a file | medium | 3.7.3, 3.6.1 |
| `key-software-backed` | `hardware_backed: false` with a protective purpose | low | 3.6.1, FIPS 140-3 |
| `key-not-active` | state is disabled / pending deletion / destroyed | info | 3.7.5 |
| `quantum-vulnerable-encryption` | RSA/EC/DH **key** used to encrypt/wrap/derive | medium | IR 8547, EO 14412, 12.3.3 |
| `quantum-vulnerable` | RSA/EC/DH/Ed used for signatures, or any certificate; medium for curves under 384 bits (P-256, Ed25519) | low | IR 8547, EO 14412, 12.3.3 |
| `quantum-reduced` | AES-128/192, short HMAC (margin note; NIST keeps AES-128/192) | info | none |
| `tls-weak-protocol` | negotiates or accepts SSLv3/TLS 1.0/1.1, or DTLS 1.0 | high | 4.2.1, 12.3.3 |
| `tls-weak-cipher` | RC4, 3DES, NULL, EXPORT, anon, MD5, RC2, IDEA | high | 4.2.1, 12.3.3 |
| `tls-no-forward-secrecy` | non-(EC)DHE suite | low | 4.2.1 |
| `tls13-not-offered` | the endpoint answered a client offering TLS 1.3 with TLS 1.2 (or DTLS 1.3 with DTLS 1.2): it cannot use hybrid ML-KEM key exchange, which exists only in TLS 1.3 and DTLS 1.3 | info | 4.2.1, IR 8547 |
| `tls-versions-not-tested` | the scanning host's OpenSSL will not offer TLS 1.0 or 1.1, so whether the server accepts them is unknown, not "no" | info | 4.2.1, 12.3.3 |
| `quantum-vulnerable-key-exchange` | TLS 1.3 group (over TCP or QUIC), SSH kex, IKEv2 group, OPC UA key agreement, WireGuard tunnel or OpenVPN `tls-groups` is classical (x25519, P-256, curve25519-sha256, RSA-OAEP …) | medium | IR 8547, EO 14412, 12.3.3 |
| `quic-key-exchange-differs` | HTTP/3 (QUIC) and TLS on TCP for the same host disagree: one negotiates a hybrid or ML-KEM group, the other a classical one | medium | IR 8547, 12.3.3 |
| `hybrid-key-exchange` | TLS 1.3 group or SSH kex is hybrid (X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519 …): allowed, but temporary | info | IR 8547 |
| `cnsa-not-compliant` | off by default, on with `--policy cnsa`: an algorithm not in CNSA 2.0; CNSA 1.0 ones until the system's category must use CNSA 2.0 exclusively ([CNSA 2.0](#cnsa-20)) | medium (low for CNSA 1.0), high after the category's date | CNSA 2.0 |
| `ike-weak-algorithm` | IKEv2 VPN gateway that accepts DH groups 1, 2 or 5, groups 22, 23 or 24, DES or 3DES, MD5 or SHA-1 when they are all a client offers | high | SP 800-131A, US joint statement, 4.2.1 |
| `ike-pq-extensions-missing` | IKEv2 gateway that does not agree to IKE_INTERMEDIATE (RFC 9242) or IKE fragmentation (RFC 7383), which carry ML-KEM key shares and ML-DSA signatures; from the `ike` probe, or from a capture when the client offered them | info | IR 8547 |
| `openvpn-weak-setting` | OpenVPN configuration with a 64-bit or broken data channel cipher (BF-CBC, DES, RC2, CAST5, none), `auth MD5`, `tls-version-min` 1.0 or 1.1, compression (VORACLE), or static-key mode | high | SP 800-131A, 4.2.1 |
| `opcua-no-security` | OPC UA server with an endpoint whose security mode is None: values read and written with no signing or encryption | high | IEC 62443-3-3, SP 800-82, 4.2.1 |
| `opcua-deprecated-policy` | OPC UA server offers Basic128Rsa15 or Basic256 (RSA PKCS#1 v1.5, SHA-1) | high | IEC 62443-3-3, SP 800-82, SP 800-131A |
| `opcua-cleartext-sign-in` | OPC UA server takes user names and passwords on an endpoint with no security, and the token policy does not encrypt them | high | IEC 62443-3-3, SP 800-82, 4.2.1, 8.3.2 |
| `ssh-key-policy-weak` | a GitLab instance whose SSH key restrictions let users add DSA keys or RSA keys under 2048 bits | medium | SP 800-131A, 8.3.2 |
| `git-signature-weak-hash` | a git signing key signed commits or tags over SHA-1, MD5 or RIPEMD-160 | medium | SP 800-131A, 4.2.1 |
| `git-commits-unsigned` | a repository with signed commits also has unsigned commits in the window | info | SP 800-218 PS.1.1 |
| `ssh-weak-algorithm` | SSH server offers SHA-1 kex or `ssh-rsa`, DSA, CBC/RC4/3DES, MD5 or truncated SHA-1 MACs | high | SP 800-131A, 12.3.3 |
| `quantum-vulnerable-host-key` | SSH server offers no hybrid post-quantum host key (`ssh-mldsa44-ed25519`): its signature could be forged by a quantum computer | low | IR 8547, 12.3.3 |
| `ssh-experimental-pq-key` | SSH key, certificate or server host key in the experimental `ssh-mldsa44-ed25519@openssh.com` format (OpenSSH 10.4, 10.5), which OpenSSH 10.6+ and GitLab reject | medium | IR 8547 |
| `unknown-algorithm` | collector could not identify the algorithm | info | 12.3.3 |
| `adcs-template-weak-key-size` | an AD CS CA publishes a template whose minimum key size is weak by the `weak-key-size` test | medium | 3.7.1, SP 800-131A |
| `hardcoded-private-key` | `code` collector: a private key or keystore in the source tree (keys under test paths are flagged in the detail). For these keys `key-exportable`, `key-software-backed` and `no-creation-date` are not raised: this finding covers them | critical | 3.6.1, 3.7.3 |
| `terraform-state-private-key` | `terraform` collector: a private key Terraform or OpenTofu keeps in plain text in its state (`tls_private_key`, `acme_certificate`, a certificate imported into ACM). For these keys `key-exportable`, `key-software-backed` and `no-creation-date` are not raised: this finding covers them | high | 3.5.1, 3.6.1 |
| `weak-hash` | `code` collector: MD5 or SHA-1 calls | medium | SP 800-131A, 3.5.1, 12.3.3 |
| `weak-cipher-mode` | `code` collector: ECB mode, including Java's `Cipher.getInstance("AES")` | high | 3.5.1, SP 800-131A |
| `keystore-weak-protection` | JKS or JCEKS; PKCS#12 with RC2, RC4, DES or 3DES, a SHA-1/MD5 MAC or under 1000 MAC iterations; or a keystore that opens with no password or a well-known one | medium | 3.6.1, 3.7.3 |
| `ct-unexpected-issuer` | `ct` collector: a public certificate from a CA not in `expected_issuers` | high | 4.2.1, 4.2.1.1 |
| `ldap-cleartext` | `network` collector: an LDAP server on 389 that refuses StartTLS | medium | 4.2.1, 12.3.3 |
| `cleartext-protocol` | `capture` source: a server seen speaking HTTP, FTP, SMTP, Telnet, LDAP, SNMP v1/v2c or Modbus/TCP with no TLS, or DNP3 with neither Secure Authentication nor TLS; sessions that moved to TLS (STARTTLS, `AUTH TLS`, LDAP StartTLS), HTTP redirects to HTTPS and CRL or OCSP downloads are not counted | medium | 4.2.1, SP 800-52 (Modbus: IEC 62443-3-3, SP 800-82) |
| `cleartext-credentials` | `capture` source: passwords, HTTP Basic or Bearer credentials, or SNMP community strings sent to a server in the clear; only the number of sessions is kept | high | 8.3.2, 4.2.1, 2.2.7 |
| `dnp3-sa-weak-algorithm` | `capture` source: DNP3 Secure Authentication with a SHA-1 MAC (HMAC-SHA-1 truncated to 4, 8 or 10 octets) or the AES-128 / HMAC-SHA-1 or RSA-1024 update key change method | medium | SP 800-131A, IEC 62443-3-3 |
| `key-reuse-on-renewal` | `kubernetes` collector: a cert-manager Certificate with `privateKey.rotationPolicy: Never` | low | 3.7.4, SP 800-57 |
| `private-key-copied` | the same private key (same public key) in more than one place: files, keystores, secrets, code. One finding per copy, naming the others; a copy outside an HSM that holds the same key says so. Keys whose public half cannot be read (encrypted, locked, non-exportable) cannot be matched | medium | 3.6.1.4, 3.6.1 |
| `private-key-world-readable` | `pem` / `files` collector: a private key file every account on the host can read (the file is o+r and every directory above it is o+x; ACLs are not read) | high | 3.6.1.3, 3.6.1.2 |
| `private-key-no-passphrase` | `pem` / `files` collector: a private key with no passphrase in a home directory or a git working tree, or an SSH user key with none. Any program running as that user can use it, AI coding agents included. Server keys in system folders are left out: the service has to read them unattended | medium | 3.6.1.2, 3.6.1.3 |
| `hsm-mfk-mismatch` | `atalla`: a unit whose MFK is not the one most of its fleet holds (every unit when no MFK has a majority), or not `expect_mfk_check` | critical | 3.6.1 |
| `hsm-pending-mfk` | `atalla`: a pending MFK is loaded, an MFK change under way or abandoned | medium | 3.6.1 |
| `hsm-self-test-failed` | `atalla`: `9A CRYPTO` did not answer PASS | critical | 3.6.1 |
| `hsm-no-pqc-mechanisms` | `pkcs11` collector: a token whose mechanism list has no ML-KEM, ML-DSA, SLH-DSA, HSS or XMSS mechanism (PKCS#11 3.2). The detail gives the model, firmware and how many RSA and EC private keys it holds. No finding when the module will not list its mechanisms | low | IR 8547, 12.3.3 |
| `working-key-not-reconciled` | `atalla`: an AKB from the key inventory that does not open on a unit, or opens to other check digits | high | 3.6.1, 3.7.5 |
| `ignore-without-reason` | `code` collector, off by default: a `keycensus:ignore` marker with no reason. With the rule on, such a line is not skipped: it is reported as usual, with this finding naming it | low | 12.3.3 |
| `crypto-library-end-of-support` | `crypto-libs` collector: an OpenSSL release line past its end of upstream support on the scan date (3.0 on 2026-09-07, 1.1.1 on 2023-09-11). The detail notes that distributions may still backport fixes | high | 12.3.4, 6.3.3 |
| `crypto-library-unused-image` | the same, in a Docker image no container on the host uses, running or stopped (`crypto-libs` with `containers: true`) | low | 12.3.4 |
| `crypto-library-no-pq-hybrid` | `crypto-libs` collector: a library version that cannot offer post-quantum hybrid key exchange (OpenSSL before 3.5, Go before 1.24, NSS before 3.105, Mbed TLS) | low | IR 8547, 12.3.3 |
| `crypto-library-pq-not-default` | `crypto-libs` collector: a version that can offer it only if enabled or built in (NSS 3.105 to 3.117, LibreSSL, GnuTLS, wolfSSL), or BoringSSL, whose version is unknown | info | IR 8547, 12.3.3 |
| `crypto-dependency-unmaintained` | `dependencies` collector: a lockfile or SBOM pins a cryptography package that is no longer developed (pycrypto, crypto-js, `dgrijalva/jwt-go`, `bcprov-jdk15on` …); the finding names its successor | medium | 12.3.4, SSDF PW.4.1 |
| `crypto-dependency-pq-upgrade` | `dependencies` collector: the version in use is older than the first one with ML-KEM or ML-DSA (Bouncy Castle 1.79, pyca/cryptography 49.0.0 …) | info | IR 8547, 12.3.4, SSDF PW.4.1 |
| `crypto-dependency-quantum-vulnerable` | `dependencies` collector: a package that offers classical public-key algorithms and, as far as keycensus knows, no ML-KEM or ML-DSA in any version (JWT libraries, node-forge, pycryptodome …) | info | IR 8547, 12.3.4, SSDF PW.4.1 |
| `chrome-p256-ca` | a certificate whose chain includes a publicly trusted P-256 CA key, or a publicly trusted P-256 CA certificate in a file, store or secret. The title names each client that rejects it and when: Windows (P-256 roots, 2027-02-23), Chrome, Edge and WebView2, Firefox and Apple (2027-03-15), each only where its own root program trusts the CA ([CHROME-P256.md](CHROME-P256.md)) | high, critical from the earliest date that applies | 4.2.1, 12.3.3 |
| `p256-private-root` | a P-256 root in a Windows root store that no public root program trusts: Microsoft has not said whether Windows' 2027-02-23 change reaches it | info | 4.2.1, 12.3.3 |
| `unlinked-asset` | a key or certificate no declared application uses, when `applications:` are declared ([LINKING.md](LINKING.md)) | info | 3.6.1.1 |
| `key-not-used` | an active key that an audit log covers has had no successful call in the window ([OBSERVED-USE.md](OBSERVED-USE.md)) | info | 3.6.1.4, 3.7.5 |

(`3.x` / `4.x` / `12.x` = PCI DSS v4.0.1 requirements.)

### Why these severities

- **critical** — something is failing *now* (expired cert).
- **high** — a control is failed outright (broken algorithm, weak key, SHA-1); an assessor will write it up.
- **medium** — a control is at risk or a real security gap (overdue rotation, exportable key,
  quantum-vulnerable *encryption* — the harvest-now-decrypt-later case).
- **low** — hygiene; fix on the next change window.
- **info** — inventory facts an assessor wants to see you *know* (PCI 12.3.3).

### The quantum rules, briefly

On 30 December 2026 NIST replaced the dates in IR 8547 (2030 and 2035 for everything) with dates per
algorithm. **Curves under 384 bits (P-256, P-224, Ed25519) are deprecated now and disallowed after 2027.
RSA from 2048 bits, P-384 and larger curves and safe-prime DH are deprecated after 2028 and disallowed after
2032.** Signing with DSA is disallowed already. "Disallowed" is about new use: verifying old signatures and
decrypting old data stay allowed. NIST does not name X25519; keycensus dates it by its size, with P-256, and
the finding says so. Executive Order 14412 puts federal high-impact systems on post-quantum key establishment by the end of 2030 and signatures
by the end of 2031.

Keys that *encrypt* are worse than keys that *sign*: ciphertext captured today can be decrypted
later, signatures cannot be forged retroactively. That is why `quantum-vulnerable-encryption` is
medium and `quantum-vulnerable` is low. Signatures on curves under 384 bits are medium too, because their
date is five years closer.

NIST does not expect to move off AES-128/192/256 or SHA-2. keycensus still flags AES-128 and AES-192
as `quantum-reduced` (info) as a margin note for data that must stay secret for decades, and the
finding cites no control. Disable it if you follow NIST's reading. Dates and sources:
[PQC-TIMELINE.md](PQC-TIMELINE.md).

Endpoints get the same treatment for key exchange. A TLS 1.3 or SSH endpoint whose negotiated key
exchange is classical gets `quantum-vulnerable-key-exchange` (medium): recorded traffic is the
harvest-now-decrypt-later case. A hybrid gets `hybrid-key-exchange` (info), because NIST IR 8547 allows
hybrids but calls them temporary and expects a second move to ML-KEM only. A pure ML-KEM group gets
nothing. The `tls-*` rules run only on TLS endpoints, never on SSH.

### CNSA 2.0

`--policy cnsa` turns on `cnsa-not-compliant`, for U.S. national security systems and the vendors and
contractors who supply them, or anyone who wants the stricter target. It grades against two suites:

| Suite | Algorithms |
|---|---|
| CNSA 2.0, the target | ML-KEM-1024, ML-DSA-87, LMS and XMSS (software and firmware signing), AES-256, SHA-384 and SHA-512 |
| CNSA 1.0, the interim floor | RSA 3072 and larger, ECDH and ECDSA on P-384 (and P-521, which the NSA's December 2026 advisory also accepts), Diffie-Hellman 3072 and larger, AES-256, SHA-384 and SHA-512 |

Anything in neither suite (P-256, X25519, Ed25519, RSA-2048, AES-128, ChaCha20, SHA-256, ML-KEM-768,
ML-DSA-44 and -65, SLH-DSA, the hybrid ML-DSA-44 + Ed25519 SSH key) gets a medium finding. A CNSA 1.0
algorithm gets a low one: it is allowed until the system's kind must use CNSA 2.0 exclusively. After that
date both are high. For endpoints it reads the negotiated key exchange (TLS `SecP384r1MLKEM1024` or
`MLKEM1024`, SSH `mlkem1024nistp384-sha384`, IKEv2 P-384 with ML-KEM-1024 are CNSA 2.0; P-384 alone is CNSA
1.0) and the cipher suites (AES-256 with SHA-384). A certificate signed with SHA-256 is in neither suite,
whatever its key. Code calls in test files are left out.

The dates per kind of system, from the NSA's CNSA 2.0 advisory and FAQ (each year is read as its end):

| `cnsa_category` | Kind of system | Support and prefer CNSA 2.0 by | Use it exclusively by |
|---|---|---|---|
| `signing` | Software and firmware signing | 2025 | 2030 |
| `web` | Web browsers, servers and cloud services | 2025 | 2033 |
| `networking` | Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| `os` | Operating systems | 2027 | 2033 |
| `niche` | Niche equipment | 2030 | 2033 |
| `custom` | Custom applications and legacy equipment | | 2033 |

New national security system acquisitions need CNSA 2.0 from 2027-01-01. Declare a source's kind with a tag,
or an application's in its `risk:` block; an IKEv2 gateway counts as networking equipment. Anything else
takes 2033 and its finding says the category was assumed:

```yaml
sources:
  - name: build-signing-hsm
    type: pkcs11
    tags: {cnsa_category: signing}
applications:
  - name: payments-portal
    risk: {cnsa_category: web}
```

On 2 December 2026 the NSA advised operators to accelerate the move without setting new dates, and asked
them to flag algorithms outside both suites, which is what this rule lists. Check the dates against the
NSA's current documents before relying on them; the pack names its sources.

## Examples

**Strict PCI programme, 180-day symmetric rotation, page on overdue keys:**

```yaml
name: pci-strict
version: "1"
effective: 2026-12-01
review_by: 2027-06-01
cryptoperiod_days:
  default: 180
  by_algorithm: {RSA: 365, EC: 365}
  by_purpose: {wrap: 730}
rules:
  rotation-overdue: {severity: high}
  key-software-backed: {severity: medium}
```

**PQC discovery only (turn everything else off):**

```yaml
name: pqc-discovery
version: "1"
extends: nist-pqc
rules:
  weak-algorithm: {enabled: false}
  weak-key-size: {enabled: false}
  rotation-overdue: {enabled: false}
  rotation-disabled: {enabled: false}
  cert-expiring-soon: {enabled: false}
  key-exportable: {enabled: false}
  key-software-backed: {enabled: false}
```

## CI gate

```bash
keycensus scan -c config.yml --fail-on high     # exit 1 if any high/critical finding
```

On a merge request, gate on what the change adds instead: `--fail-on-new-rule quantum-vulnerable` and
`--fail-on-quantum-increase` against the main branch's last scan. [CI.md](CI.md) has the GitHub Actions and
GitLab CI jobs.

## Who can fix it

Every finding carries `fix_owner`, whose fix it is, and `fix_owner_why`:

| `fix_owner` | When | What you do |
|---|---|---|
| `you` | everything not recognised below: your keys, certificates and CAs (AD CS, Vault PKI and the other key stores are always yours) | fix it |
| `public-ca` | a CA certificate whose subject names a public certification authority (DigiCert, Sectigo, Let's Encrypt, GlobalSign and the other CCADB members), found in a TLS chain, a file or the CT logs | nothing to the CA certificate; replace your certificates when the CA moves |
| `os-vendor` | a certificate in the operating system's trust store (`/etc/ssl/certs`, `/etc/pki/ca-trust/extracted`, the macOS system roots, the Windows AuthRoot store), a public CA's or the OS vendor's root in the macOS System keychain or the Windows Root and CA stores, or a crypto library the OS packages installed | keep the OS updated |
| `product-vendor` | a CA bundle shipped in a product or runtime (a JDK's `cacerts`, `certifi`, `botocore`), or a key the cloud provider manages (AWS-managed KMS keys) | upgrade the product; the provider rotates its keys |

Certificates you added to a trust store yourself (`/usr/local/share/ca-certificates`,
`/etc/pki/ca-trust/source/anchors`) stay yours, and so do CA certificates an administrator, MDM or Group
Policy put in the macOS System keychain or the Windows Root and CA stores. The test is narrow on purpose: anything it does not
recognise is yours.

The report lists your findings first and puts the rest in "For someone else to fix", with the reason for
each. The executive summary counts only yours as problems to fix now and says in one sentence how many
more belong to someone else. `keycensus triage` plans only yours unless you pass `--everyone`, and the MCP
`list_findings` tool returns only yours unless asked for `fix_owner`. The scan summary prints the split.
