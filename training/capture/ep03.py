"""Episode 3: HSMs and key managers (pkcs11, vault, voltage, ciphertrust, keysafe5, atalla)."""

from common import EPISODES, REPO, REPORT, Screens, hl, seg, write_episode

EP = "03"
s = Screens(EPISODES / EP / "screens", EP, "Episode 3 · HSMs and key managers")
S = []
COL = REPO / "docs/COLLECTORS.md"


def assets(filter_text: str, name: str, height: int = 820) -> str:
    return s.report(
        REPORT,
        "#q",
        height=height,
        name=name,
        width=1250,
        js=f"document.getElementById('q').value='{filter_text}';filterRows()",
    )


S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 3",
            "HSMs and key managers",
            "PKCS#11 HSMs, HashiCorp Vault, Voltage, CipherTrust, KeySafe 5 and Atalla payment HSMs.",
        ),
        """This episode covers the sources that hold your most valuable keys: hardware security modules
             and key managers. For each one you will see the configuration, what KeyCensus reads, the
             permission it needs, and what the results look like.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.points(
            "Two ways in",
            [
                "<b>PKCS#11</b>, the standard HSM interface: Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco, "
                "YubiHSM, SoftHSM",
                "<b>Management APIs</b>: Vault, CipherTrust Manager, KeySafe 5; an <b>export</b> for Voltage; the "
                "<b>host port</b> for Atalla",
                "Always <b>metadata only</b>: label, algorithm, size, flags, dates. Never the key value",
            ],
            name="two-ways",
        ),
        """There are two ways to reach these keys. Most general-purpose HSMs speak PKCS#11, so one collector
    covers Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco and others. Key managers have their own
    management APIs, which also tell you things PKCS#11 cannot, such as rotation settings and who is
    allowed to use a key. In every case KeyCensus reads metadata only: the label, the algorithm and size,
    the flags and the dates. It never reads a key value.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `pkcs11`", name="pkcs11-doc"),
        """Here is the pkcs11 source. You give it the vendor's PKCS#11 library, which partition or slot
             to open, and where the PIN comes from. The table lists the usual library path for each vendor.
             Hardware backed defaults to true; set FIPS validated if the module is validated, and the CBOM
             will carry that. Each partition also becomes an asset of its own, with its firmware and the
             post-quantum mechanisms it offers.""",
        "PKCS#11 HSMs",
    )
)

S.append(
    seg(
        s.points(
            "PKCS#11 in practice",
            [
                "Run KeyCensus <b>where the vendor client is installed</b> and registered with the HSM",
                "Use a <b>Crypto User</b> (read) role, never Crypto Officer or Security Officer",
                "It calls <code>C_FindObjects</code> and <code>C_GetAttributeValue</code>; never <code>CKA_VALUE</code>, "
                "wrap or export",
                "PKCS#11 has no mandatory creation date: without <code>CKA_START_DATE</code> you get "
                "<code>no-creation-date</code>",
            ],
            name="pkcs11-notes",
        ),
        """A few things to know. PKCS#11 is a library loaded into the process, so KeyCensus has to run on a
    host where the vendor's client is installed and registered with the HSM, usually a crypto operations
    host. Give it a Crypto User role, which can read, never a Crypto Officer. It finds objects and reads
    their attributes, and it never asks for a key's value, and never wraps or exports anything. One gap is
    in the standard itself: PKCS#11 has no mandatory creation date, so unless your HSM sets a start date,
    keys come back without one and get an informational no-creation-date finding. That is a real gap in
    your records, and worth fixing at the source.""",
    )
)

S.append(
    seg(
        assets("softhsm", "pkcs11-assets"),
        """This is the demo's SoftHSM token in the report's asset list, filtered by source. Each key shows
             its algorithm and size, a quantum column, the source, its state and its flags. You can see a
             3DES key marked classically weak, RSA and elliptic-curve keys marked quantum-vulnerable, and a
             key-encryption key flagged exportable. The used-by column shows the applications that claim each
             key, from the applications block we saw in episode two.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `vault`", name="vault-doc"),
        """Next, HashiCorp Vault. KeyCensus reads Transit keys and certificates issued by PKI mounts. By
             default it discovers the mounts through sys mounts; you can also list them. From each Transit key
             it reads the type, every version's creation time, so the oldest is the creation date and the
             newest the last rotation, the auto-rotate period, and whether the key is exportable.""",
        "HashiCorp Vault",
    )
)

POLICY = (REPO / "deploy/vault/keycensus-policy.hcl").read_text()
S.append(
    seg(
        s.file(
            "deploy/vault/keycensus-policy.hcl",
            POLICY,
            name="vault-policy",
            highlight=hl(POLICY, 1, "path ", "capabilities"),
            src="deploy/vault/keycensus-policy.hcl",
        ),
        """The Vault policy KeyCensus needs ships in the deploy folder. Read on sys mounts to find the
             mounts. List and read on Transit keys, which returns metadata, never key material. List and read
             on PKI certificates, which are public anyway. And, optionally, list and read on ACL policies, so
             KeyCensus can say which policy grants use of which key. That is the used-by information doctor
             warned about in episode two.""",
    )
)

S.append(
    seg(
        assets("vault", "vault-assets", height=1800),
        """In the demo, Vault holds Transit keys and certificates from a PKI mount. You can see the
             exportable RSA key, AES-128, which is fine today but noted as quantum-reduced, the keys with
             rotation turned on, and the PKI certificates, including one that expires within a day.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `voltage`", name="voltage-doc"),
        """Voltage SecureData has no public inventory API, so KeyCensus reads an export, from a file or a
             URL. Field map renames your export's columns to the ones KeyCensus expects. Algorithm names are
             normalised, so FF1-AES-256 becomes AES-256 with the format-preserving mode kept as a detail, and
             the many ways of writing a key's state are mapped to active or deactivated.""",
        "Voltage",
    )
)

S.append(
    seg(
        assets("voltage", "voltage-assets", height=700),
        """The demo's mock export has a 3DES key, software-only keys, and keys that have not been
             rotated in years, which produce rotation findings against the cryptoperiods in the policy pack.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `ciphertrust`", name="ciphertrust-doc"),
        """Thales CipherTrust Manager is read over its REST API, beyond what PKCS#11 shows: every key,
             its state, its usage mask and its lifecycle dates. A user in a group with read access to keys is
             enough, and only key metadata is requested. The what-maps line shows how CipherTrust's fields
             become KeyCensus fields; CipherTrust's states, pre-active, active, deactivated, compromised and
             destroyed, are kept.""",
        "CipherTrust and KeySafe 5",
    )
)

S.append(
    seg(
        s.doc(COL, "## `keysafe5`", name="keysafe5-doc"),
        """Entrust KeySafe 5 gives the whole nShield estate: every application key in the Security World,
             how it is protected, by the module, a softcard or an operator card set, and which HSMs hold it.
             Security World keys count as hardware-backed and FIPS-validated by default; set those options to
             false for softcard keys if your assessor disagrees. Both of these collectors were written from the
             vendors' API references and tested against mocks, and the documentation says so. Field map covers
             a version whose names differ.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `atalla`", name="atalla-doc"),
        """Last, Utimaco Atalla payment HSMs. An Atalla keeps one key inside, the master file key or MFK.
             Every working key, for PINs, MACs, card verification and key encryption, lives outside in the
             application's key database, encrypted under the MFK as an AKB. KeyCensus connects to each unit's
             host port and asks three read-only questions: its identity, the MFK check digits, and its self
             test. If you give it the key inventory, it checks every AKB on every unit, and the HSM returns only
             check digits.""",
        "Atalla payment HSMs",
    )
)

S.append(
    seg(
        s.points(
            "What Atalla findings mean",
            [
                "<code>hsm-mfk-mismatch</code> · critical: a unit on a different MFK from its fleet, or from the ceremony record",
                "<code>hsm-pending-mfk</code> · an MFK change under way, or abandoned",
                "<code>hsm-self-test-failed</code> · the unit's self test did not pass",
                "<code>working-key-not-reconciled</code> · a working key that does not open on a unit, or opens to other check digits",
            ],
            name="atalla-findings",
        ),
        """The Atalla findings are specific to payment HSMs. MFK mismatch is critical: a unit whose master key
    differs from the rest of its fleet, or from the check digits recorded at the key ceremony, will fail
    every transaction routed to it. A pending MFK means a key change is under way or was abandoned. A
    failed self test speaks for itself. And a working key that does not reconcile means the key database and
    the HSMs disagree. A unit that does not answer is a coverage gap, not a failure of the whole fleet.""",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "HSMs over PKCS#11: run beside the vendor client, with a <b>read-only</b> role",
                "Key managers: <b>least-privilege grants</b> are in <code>deploy/</code>, and doctor checks them",
                "Exports (Voltage) and mocks (CipherTrust, KeySafe 5) are <b>labelled honestly</b> in QUALIFICATION.md",
                "Next: AWS, Azure and Google Cloud key services, one account or a whole organization",
            ],
            name="summary",
        ),
        """To remember: PKCS#11 HSMs need KeyCensus beside the vendor client with a read-only role. Key managers
    need the least-privilege grants in the deploy folder, and doctor tells you when one is missing. Each
    collector's test bed and limits are listed in the qualification document, so you know which have run
    against real systems and which against recorded responses. Next episode: the cloud key services.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "hsms-and-key-managers",
        "title": "KeyCensus training 3: HSMs and key managers",
        "description": (
            "PKCS#11 HSMs (Thales Luna, Entrust nShield, AWS CloudHSM, Utimaco), HashiCorp Vault Transit and "
            "PKI, OpenText Voltage exports, Thales CipherTrust Manager, Entrust KeySafe 5 and Utimaco Atalla "
            "payment HSMs: configuration, permissions, and what KeyCensus reads from each."
        ),
        "links": [
            "Collectors: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Qualification: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/QUALIFICATION.md",
        ],
    },
    S,
)
