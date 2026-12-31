# Post-quantum transition timeline

The dates that drive the `quantum-*` rules, and what keycensus gives you for each. Every entry links
to its source. Last checked: 31 December 2026.

| Date | What happened | Binding? | What keycensus gives you |
|---|---|---|---|
| Aug 2024 | NIST publishes FIPS 203 (ML-KEM, key establishment), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA, signatures) | Standard | ML-KEM, ML-DSA and SLH-DSA assets are recognised as `quantum-safe` with their NIST security category in the CBOM |
| 31 Mar 2025 | PCI DSS requirement 12.3.3 takes effect: an inventory of cipher suites and protocols in use, a plan for weakened algorithms, reviewed at least annually | Yes, for PCI scope | The CBOM is the inventory; `quantum-*`, `weak-*` and `tls-*` findings are the input to the plan; a scheduled scan is the annual review |
| Jan 2026 | G7 Cyber Expert Group roadmap for the financial sector: critical systems in 2030 to 2032, 2035 as a general target for the rest | No, it states it sets no regulatory expectations | Its first phase is "discovery and inventory" of cryptographic assets, protocols and third-party dependencies; `used_by` and SBOM linking cover the dependency part |
| 22 Jun 2026 | US Executive Order 14412: federal high value assets and high-impact systems move to post-quantum key establishment by 31 Dec 2030 and post-quantum signatures by 31 Dec 2031. It also directs NIST and CISA to write guidance for a cryptographic bill of materials | Yes, for federal agencies; contractors through FAR rules to follow | `quantum-vulnerable-encryption` maps to the 2030 key-establishment deadline, `quantum-vulnerable` to the 2031 signature deadline; both cite `US-EO-14412` |
| Jul 2026 | DigiCert survey of 1,001 IT and security decision makers (US, UK, Australia): 87% are planning, testing or implementing PQC; 7% have quantum-safe or hybrid cryptography across most of their certificates | Data | The gap between those two numbers is mostly inventory: you cannot replace certificates you have not found. The `pem`, `tls`, `vault` and `adcs` collectors find them |
| 27 Oct 2026 | NIST IR 8547, final. Its dates (deprecated after 2030, disallowed after 2035) were replaced on 30 December 2026, below. ML-KEM-768 is the recommended default. Hybrids stay allowed, but NIST calls them temporary and expects a second move to PQC only | NIST guidance; binding where FIPS or federal policy applies | `quantum-vulnerable` findings fire for every RSA and ECC key regardless of size; TLS and SSH endpoints are classified as classical, `hybrid` (allowed, temporary) or ML-KEM by their negotiated key exchange; findings cite `NIST-IR-8547`; the report's executive summary and PQC readiness bar show the share left to migrate |
| 2 Dec 2026 | The NSA advises owners, operators and vendors of national security systems to accelerate the move to post-quantum cryptography; ONCD, NSA and CISA issue a joint statement | Advice for national security systems | `--policy cnsa` lists what is outside CNSA 2.0 and 1.0 |
| 30 Dec 2026 | NIST publishes new transition timelines, with a date per algorithm ([below](#nists-dates-per-algorithm)) | Binding where FIPS or federal policy applies | Each finding, the executive summary, `pqc-plan` and the `nist-pqc` pack use the date of the algorithm and curve found |
| 30 Dec 2026 | Joint statement of ODNI, ONCD, NSA, CISA and NIST: mitigate DSA, deprecated DH groups such as IKE 22, 23 and 24, and pairing-based cryptography immediately; then move prime-field curves other than P-384 and P-521 quickly. National security systems go to CNSA 2.0, with CNSA 1.0 until then | Guidance | `weak-algorithm` for DSA, `ike-weak-algorithm`, `pairing-based-crypto` (all high); curves under 384 bits are graded above RSA and P-384 |

## NIST's dates per algorithm

NIST's page says these statuses and dates supersede those in SP 800-131A and IR 8547:

| Algorithm | Deprecated | Disallowed for new use |
|---|---|---|
| P-224, P-256, Ed25519, K-233, B-233, K-283, B-283 | now | after 31 Dec 2027 |
| RSA from 2048 bits, P-384, P-521, Ed448, safe-prime DH from 2048 bits | after 31 Dec 2028 | after 31 Dec 2032 |
| K-409, B-409, K-571, B-571 | now | after 31 Dec 2032 |
| DSA signing, DH with FIPS 186-type parameters (IKE groups 22, 23, 24), RSA and DH under 2048 bits, curves under 224 bits | | already |

- Disallowed means no new signatures or keys. Verifying old signatures and recomputing keys for data already
  protected stay allowed, as legacy use.
- A classical algorithm can stay as one half of a hybrid with an approved post-quantum one, so
  X25519MLKEM768 and `ssh-mldsa44-ed25519` are not affected by the 2027 date.
- NIST's page does not name X25519, X448, secp256k1 or Brainpool curves. keycensus dates them by size, so
  X25519 goes with P-256, and the finding says NIST does not name it. This is a reading for planning; it does
  not make them approved for FIPS use.
- Pairing-friendly curves are not in NIST's tables either. The finding rests on the joint statement.

The table is in `keycensus/analysis/transitions.py`, and a test checks it against the data file NIST publishes
with the page (version 0.1.0).

## The executive summary

`report.html` opens with four plain lines: what to fix now, what to plan, what is already done and what was
not checked (`executive.brief` in `inventory.json`). Quantum migration is a plan there, never an alarm: only
critical and high findings are red. The figures built from these dates are further down, under "Post-quantum
readiness". The same numbers are in `inventory.json` under `executive`, in the console output of
`keycensus scan`, and in Prometheus. The summary counts keys and
certificates (the public half of a key pair is folded into its private key) and probed endpoints, as
of the scan date.

| Row | Date | Counts | Basis |
|---|---|---|---|
| Now | in force since 31 Mar 2025 | Assets with a `weak-algorithm`, `weak-key-size`, `deprecated-signature-hash`, `adcs-template-weak-key-size`, `tls-weak-protocol`, `tls-weak-cipher` or `ssh-weak-algorithm` finding | PCI DSS 12.3.3, SP 800-131A |
| Small curves | 31 Dec 2027 | Keys and certificates on curves under 384 bits (P-256, Ed25519, X25519), and endpoints whose key exchange uses only such a curve | NIST timelines |
| Key establishment | 31 Dec 2030 | Quantum-vulnerable keys used to encrypt, decrypt, wrap, unwrap or derive, DH and X25519 keys, and endpoints with classical key exchange | EO 14412 |
| Signatures | 31 Dec 2031 | Quantum-vulnerable signing keys and every quantum-vulnerable certificate | EO 14412 |
| Disallowed | 31 Dec 2032 | Everything still quantum-vulnerable, plus classical endpoints | NIST timelines |

Choices worth knowing:

- CA certificates are counted apart from the headline percentage, because every TLS endpoint serves a few
  and most belong to a public CA. The headline gives their number, and the rows include them and say how
  many. Replace the ones you run; the rest move when your CA does.
- A key that both signs and decrypts falls due at the earlier date (2030).
- A quantum-vulnerable key with no recorded purpose appears only in the rows for NIST's dates (2027 and
  2032), and the report says how many there are. If it could be used to encrypt, plan it for 2030.
- "Still valid on the date" counts keys and certificates whose expiry falls after the deadline. Those
  will still be in service when the date passes, so waiting for normal renewal is too late.
- Hybrid endpoints meet the 2027 and 2030 dates and are not counted as due; the summary reminds you that
  IR 8547 expects a second move to pure ML-KEM.
- EO 14412 binds federal high-value assets and high-impact systems only. The rows count the whole
  scan; scan federal-scope sources separately if you need the federal figure.

Metrics: `keycensus_quantum_vulnerable_ratio`, `keycensus_pqc_milestone_assets{milestone,date,kind}`
(`kind` is `asset` or `endpoint`) and `keycensus_pqc_milestone_days_left{milestone,date}`. For example,
to alert when anything is still waiting on the 2030 key-establishment date with a year to go:

```promql
keycensus_pqc_milestone_assets{milestone="key-establishment-2030"} > 0
  and on(milestone) keycensus_pqc_milestone_days_left < 365
```

Up to 0.46 the last row was `disallowed-2035`. It is now `disallowed-2032`, and `small-curves-2027` is new:
change any dashboard or alert that names the old one.

## What changed from IR 8547

Until 30 December 2026 every quantum-vulnerable algorithm had the same two dates, 2030 and 2035. RSA and P-384
now go three years sooner, and P-256 and Ed25519 eight. A plan that moved RSA to P-256 as a first step needs
another look: P-256 is now the one that ends first. P-384 and RSA-3072 last until 2032.

## What changed from the 2024 draft of IR 8547

The November 2024 draft deprecated only the 112-bit algorithms (RSA-2048, P-224) in 2030 and left
128-bit ones such as RSA-3072 and P-256 until 2035. The final report deprecated all of them in 2030.
keycensus already treated every RSA and ECC key as quantum-vulnerable, so no rule changed; the control text
did.

The final report also says NIST does not expect to move off AES-128, AES-192, AES-256 or SHA-2 as
part of this transition. keycensus still flags AES-128 and AES-192 as `quantum-reduced` (info), but
the finding no longer cites IR 8547, because IR 8547 does not ask for that change. Turn it off if
your programme agrees with NIST:

```yaml
rules:
  quantum-reduced: {enabled: false}
```

SHA-1 is disallowed in FIPS 140 validated modules after 2030; `deprecated-signature-hash` now cites
IR 8547 as well as SP 800-131A.

## Hybrid key exchange

The `tls`, `ssh` and `network` collectors report the key exchange each endpoint negotiates. TLS 1.3
groups are read from the server's first reply to a ClientHello that offers X25519MLKEM768 the way
browsers do; SSH key exchange algorithms from the server's KEXINIT. Hybrids (X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512) are classified
`hybrid`: allowed by IR 8547 but temporary, reported as an info finding so the second transition stays
on the plan. Classical key exchange is `quantum-vulnerable-key-exchange` (medium). Details in
[COLLECTORS.md](COLLECTORS.md#key-exchange-classical-hybrid-or-ml-kem).

## Migration order

The dates say what must move by when. `keycensus pqc-plan` says which application moves first, and why:

```bash
keycensus pqc-plan -i out/inventory.json                 # text; -f json for tools
keycensus pqc-plan -i out/inventory.json --crqc-year 2030
```

```
 1. payments-api  [start now]  owner: payments-team
    X 10 + Y 2 vs Z 6: AT RISK; 2 key-establishment, 0 signature, 1 already post-quantum
    - harvest now, decrypt later: its data must stay confidential 10 years and the move takes 2, 12 in all,
      past the 6 years assumed until a quantum computer
    - pci data
    - internet exposure
    - effort medium: 2 key(s), certificate(s) and endpoint(s) in 1 place(s); hardware or payment key stores (pkcs11)
```

It applies Mosca's inequality per application. Data protected today by RSA or elliptic-curve key
establishment can be recorded now and read later, so it is at risk when X (how long it must stay
confidential) + Y (how long the migration takes) is more than Z (years until a quantum computer can break
it). Signatures cannot be forged after the fact, so signing keys only need to move before Z.

| Input | Declared under the application's `risk:` | Otherwise |
|---|---|---|
| Data classification | `classification`: public, internal, confidential, restricted or pci | `pci` for an application tagged `pci_scope`, then the CMDB's `data_classification`, else unknown |
| X, years confidential | `confidential_years` | public 0, internal 2, confidential 5, restricted 10, pci 7, unknown 5 |
| Exposure | `exposure`: internet, partner or internal | internet when the scan saw it in the CT logs, internal for an endpoint it reached, else unknown |
| Post-quantum support | `replacement`: supported, planned or unsupported | supported when the application already has a hybrid or ML-KEM endpoint, else unknown |
| Y, migration years | `migration_years` | from the effort: 1 year small (3 or fewer keys, certificates and endpoints), 2 medium (up to 10), 3 large; one size up for HSMs, payment HSMs, key managers and CAs |
| Z | `--crqc-year` (default 2032, when NIST disallows the last of these algorithms) | |

```yaml
applications:
  - name: payments-api
    owner: payments-team
    pci_scope: true
    risk:
      classification: pci
      confidential_years: 10
      exposure: internet
      replacement: planned
```

Each application gets a priority: start now (X + Y > Z, its key-establishment move would finish after
2030, the date in EO 14412, or its move would finish after NIST disallows an algorithm it uses: 2027 for P-256,
Ed25519 and X25519), next (two years of margin or less, sensitive data with key establishment,
or a high score), later, or nothing to move. The reasons are listed with it, and every value that was
assumed rather than declared is named, so the plan can be corrected rather than trusted blindly. Keys no
application claims are counted and not ranked; link them first ([LINKING.md](LINKING.md)).

Z is a planning assumption, not a prediction. The order is in the report under "Post-quantum readiness",
and the MCP `pqc_plan` tool returns it with `by: application`.

For an application whose code the `code` collector scanned, the plan also says whether swapping its
algorithms is a code change (the algorithm is written in the code or a constant) or a configuration change
(it is read from an environment variable, a configuration file or framework settings):

```
    - algorithms in its code: mostly code to swap (12 call(s) set the algorithm in code, 3 read it from configuration)
```

A code change needs a release; a configuration change needs a deployment, once the application's libraries
support post-quantum algorithms. It does not change the order. See
[CODE-ANALYSIS.md](CODE-ANALYSIS.md#where-the-algorithm-comes-from).

## Other ways to rank

Mosca's inequality is one of several methods NCCoE surveys for prioritising the migration (SP 1800-38B,
preliminary draft, section 3.4.3): the Quantum Threat Timeline and Mosca's theorem, CARAF (the Crypto Agility
Risk Assessment Framework), the FS-ISAC cryptographic agility index for financial institutions, the GSMA's
guidance for telecoms operators, the factors in the CISA/DHS post-quantum roadmap ("how long does the data
need to be protected?") and threat modelling for cyber-physical systems. keycensus implements Mosca because
its inputs (how long data must stay confidential, how long the move takes) map onto what the inventory
already knows. The others ask for judgements an inventory cannot make, such as business impact, but the
plan's inputs (`classification`, `exposure`, `replacement`, the effort) are the same facts they start from.

## CNSA 2.0

For U.S. national security systems, and those who supply them, the NSA's CNSA 2.0 sets a stricter target
than NIST: ML-KEM-1024 and ML-DSA-87 only, with a date per kind of system (software and firmware signing and
networking equipment by 2030; browsers, servers, cloud services, operating systems and custom applications
by 2033). `keycensus scan --policy cnsa` grades against it; see [POLICY.md](POLICY.md#cnsa-20).

## What keycensus does not cover yet

- The NIST and CISA CBOM guidance called for by EO 14412 is not published yet. The CBOM is
  CycloneDX 1.6; once the minimum elements are out, docs/CBOM.md will map each one to a field.

## Sources

- NIST, *Cryptographic Transitions: Timelines*, 30 December 2026, with the data as JSON and CSV:
  https://csrc.nist.gov/projects/crypto-transitions/timelines
- ODNI, ONCD, NSA, CISA and NIST, follow-up joint statement on post-quantum cryptography, 30 December 2026:
  https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/
- ONCD, NSA and CISA, joint statement, 2 December 2026:
  https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final, 27 October 2026:
  https://csrc.nist.gov/pubs/ir/8547/final (https://doi.org/10.6028/NIST.IR.8547)
- NIST FIPS 203, 204 and 205, August 2024: https://csrc.nist.gov/projects/post-quantum-cryptography
- PCI DSS v4.0.1, requirement 12.3.3: https://www.pcisecuritystandards.org/
- G7 Cyber Expert Group, *Advancing a coordinated roadmap for the transition to post-quantum
  cryptography in the financial sector*, January 2026:
  https://home.treasury.gov/system/files/136/G7-CEG-Quantum-Roadmap.pdf
- Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks*, 22 June 2026
  (summary with section references: https://blog.cloudflare.com/post-quantum-eo-2026)
- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0* and the CNSA 2.0 FAQ:
  https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF; and *Immediate Actions
  to Push Toward Post-Quantum*, 2 December 2026: https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/
- DigiCert, *Quantum Readiness Outlook*, 23 July 2026:
  https://www.digicert.com/news/quantum-security-deployment-remains-stuck
- NIST SP 1800-38B, *Migration to Post-Quantum Cryptography: Quantum Readiness: Cryptographic Discovery*, Volume B, preliminary draft, December 2023
  https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38b-preliminary-draft.pdf

Dates and requirements are paraphrased. Read the source before you rely on one.
