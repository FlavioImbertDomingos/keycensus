# KeyCensus training 3: HSMs and key managers

PKCS#11 HSMs (Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco), HashiCorp Vault Transit and PKI, OpenText Voltage exports, Thales CipherTrust Manager, Entrust KeySafe 5 and Utimaco Atalla payment HSMs: configuration, permissions, and what KeyCensus reads from each.

## Welcome

Screen: `01-title.png`

This episode covers the sources that hold your most valuable keys: hardware security modules and key managers. For each one you will see the configuration, what KeyCensus reads, the permission it needs, and what the results look like.

Screen: `02-two-ways.png`

There are two ways to reach these keys. Most general-purpose HSMs speak PKCS#11, so one collector covers Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco and others. Key managers have their own management APIs, which also tell you things PKCS#11 cannot, such as rotation settings and who is allowed to use a key. In every case KeyCensus reads metadata only: the label, the algorithm and size, the flags and the dates. It never reads a key value.

## PKCS#11 HSMs

Screen: `03-pkcs11-doc.png`

Here is the pkcs11 source. You give it the vendor's PKCS#11 library, which partition or slot to open, and where the PIN comes from. The table lists the usual library path for each vendor. Hardware backed defaults to true; set FIPS validated if the module is validated, and the CBOM will carry that.

Screen: `04-pkcs11-notes.png`

A few things to know. PKCS#11 is a library loaded into the process, so KeyCensus has to run on a host where the vendor's client is installed and registered with the HSM, usually a crypto operations host. Give it a Crypto User role, which can read, never a Crypto Officer. It finds objects and reads their attributes, and it never asks for a key's value, and never wraps or exports anything. One gap is in the standard itself: PKCS#11 has no mandatory creation date, so unless your HSM sets a start date, keys come back without one and get an informational no-creation-date finding. That is a real gap in your records, and worth fixing at the source.

Screen: `05-pkcs11-assets.png`

This is the demo's SoftHSM token in the report's asset list, filtered by source. Each key shows its algorithm and size, a quantum column, the source, its state and its flags. You can see a 3DES key marked classically weak, RSA and elliptic-curve keys marked quantum-vulnerable, and a key-encryption key flagged exportable. The used-by column shows the applications that claim each key, from the applications block we saw in episode two.

## HashiCorp Vault

Screen: `06-vault-doc.png`

Next, HashiCorp Vault. KeyCensus reads Transit keys and certificates issued by PKI mounts. By default it discovers the mounts through sys mounts; you can also list them. From each Transit key it reads the type, every version's creation time, so the oldest is the creation date and the newest the last rotation, the auto-rotate period, and whether the key is exportable.

Screen: `07-vault-policy.png`

The Vault policy KeyCensus needs ships in the deploy folder. Read on sys mounts to find the mounts. List and read on Transit keys, which returns metadata, never key material. List and read on PKI certificates, which are public anyway. And, optionally, list and read on ACL policies, so KeyCensus can say which policy grants use of which key. That is the used-by information doctor warned about in episode two.

Screen: `08-vault-assets.png`

In the demo, Vault holds seven Transit keys and three certificates. You can see the exportable RSA key, AES-128, which is fine today but noted as quantum-reduced, the keys with rotation turned on, and the PKI certificates, including one that expires within a day.

## Voltage

Screen: `09-voltage-doc.png`

Voltage SecureData has no public inventory API, so KeyCensus reads an export, from a file or a URL. Field map renames your export's columns to the ones KeyCensus expects. Algorithm names are normalised, so FF1-AES-256 becomes AES-256 with the format-preserving mode kept as a detail, and the many ways of writing a key's state are mapped to active or deactivated.

Screen: `10-voltage-assets.png`

The demo's mock export has a 3DES key, software-only keys, and keys last rotated 800 days ago, which produce rotation findings against the cryptoperiods in the policy pack.

## CipherTrust and KeySafe 5

Screen: `11-ciphertrust-doc.png`

Thales CipherTrust Manager is read over its REST API, beyond what PKCS#11 shows: every key, its state, its usage mask and its lifecycle dates. A user in a group with read access to keys is enough, and only key metadata is requested. The what-maps line shows how CipherTrust's fields become KeyCensus fields; CipherTrust's states, pre-active, active, deactivated, compromised and destroyed, are kept.

Screen: `12-keysafe5-doc.png`

Entrust KeySafe 5 gives the whole nShield estate: every application key in the Security World, how it is protected, by the module, a softcard or an operator card set, and which HSMs hold it. Security World keys count as hardware-backed and FIPS-validated by default; set those options to false for softcard keys if your assessor disagrees. Both of these collectors were written from the vendors' API references and tested against mocks, and the documentation says so. Field map covers a version whose names differ.

## Atalla payment HSMs

Screen: `13-atalla-doc.png`

Last, Utimaco Atalla payment HSMs. An Atalla keeps one key inside, the master file key or MFK. Every working key, for PINs, MACs, card verification and key encryption, lives outside in the application's key database, encrypted under the MFK as an AKB. KeyCensus connects to each unit's host port and asks three read-only questions: its identity, the MFK check digits, and its self test. If you give it the key inventory, it checks every AKB on every unit, and the HSM returns only check digits.

Screen: `14-atalla-findings.png`

The Atalla findings are specific to payment HSMs. MFK mismatch is critical: a unit whose master key differs from the rest of its fleet, or from the check digits recorded at the key ceremony, will fail every transaction routed to it. A pending MFK means a key change is under way or was abandoned. A failed self test speaks for itself. And a working key that does not reconcile means the key database and the HSMs disagree. A unit that does not answer is a coverage gap, not a failure of the whole fleet.

## Summary

Screen: `15-summary.png`

To remember: PKCS#11 HSMs need KeyCensus beside the vendor client with a read-only role. Key managers need the least-privilege grants in the deploy folder, and doctor tells you when one is missing. Each collector's test bed and limits are listed in the qualification document, so you know which have run against real systems and which against recorded responses. Next episode: the cloud key services.
