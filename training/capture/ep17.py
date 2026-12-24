"""Episode 17: what's new in 0.34.0 (cryptography packages, OpenPGP key files, the NCCoE SARIF profile)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "17"
VERSION = "0.34.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Cryptography packages, OpenPGP key files and the NCCoE SARIF profile.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. A new source lists the cryptography packages your
             applications pull in, the files source now reads OpenPGP keys, and the SARIF output follows the
             common format NIST's NCCoE proposes for discovery tools.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We'll take the three main changes in turn.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "## `dependencies`",
            upto="Each package and version found",
            name="deps-sources",
        ),
        """The code source sees the crypto calls an application makes. The new dependencies source sees the
             cryptography packages it pulls in, including ones no line of its own code names. It reads lockfiles
             for npm, Python, Java, Go, .NET and Rust, and CycloneDX SBOMs, and matches them against a list of
             cryptography packages that ships with KeyCensus.""",
        "Cryptography packages",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "Each package and version found",
            upto="Nothing is installed",
            name="deps-assets",
        ),
        """Each match is a library asset, linked to the project it came from, with the algorithms the package
             brings and whether the version in use has ML-KEM or ML-DSA. If a later version does, the finding
             names it. A package nobody maintains any more is a medium finding. Only exact versions count, so
             point it at lockfiles, not at manifests with version ranges.""",
    )
)

S.append(
    seg(
        s.points(
            "OpenPGP key files on disk",
            [
                "Exports: <code>*.asc</code>, <code>*.gpg</code>, <code>*.pgp</code>",
                "Keyrings: <code>pubring.gpg</code>, <code>secring.gpg</code>, <code>trustedkeys.gpg</code>, "
                "and GnuPG's <code>pubring.kbx</code>",
                "Each primary key and subkey: algorithm, size or curve, fingerprint, user IDs, usage, expiry, "
                "revocation",
                "Secret keys: only whether a passphrase protects them",
            ],
            name="openpgp",
        ),
        """The files source now reads OpenPGP keys: exported key files, old style keyrings and GnuPG's keybox.
             Each primary key and subkey becomes an asset with its algorithm, fingerprint, user IDs, what it may
             do, and when it expires. For a secret key, only one byte is read, the one that says whether a
             passphrase protects it, so a key left without one is flagged like any private key in the clear.""",
        "OpenPGP keys",
    )
)

S.append(
    seg(
        s.doc(D / "SARIF.md", "## The NCCoE common output format", name="sarif"),
        """NIST's National Cybersecurity Center of Excellence proposes a common SARIF profile, so results
             from several discovery tools can be merged. KeyCensus now follows it: every rule carries its full
             description and a link, and every result names the algorithm by its OID name and the asset by a
             unique identifier, such as a certificate's hash or a key's fingerprint. The text GitHub shows is
             unchanged.""",
        "The NCCoE SARIF profile",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The source: <code>type: dependencies</code>, <code>paths:</code>, <code>sboms:</code>, "
                "in <code>docs/COLLECTORS.md</code>",
                "The rules: <code>crypto-dependency-unmaintained</code>, <code>crypto-dependency-pq-upgrade</code>",
                "In a merge request: <code>--fail-on-new-rule 'crypto-dependency-*'</code>",
                "The SARIF profile: <code>docs/SARIF.md</code>",
            ],
            name="next",
        ),
        """To stop a merge request that adds an unmaintained crypto package, gate on the new rules, as the CI
             guide shows. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-34-0",
        "title": f"KeyCensus training 17: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.34.0: a dependencies source that lists the cryptography packages in lockfiles and "
            "CycloneDX SBOMs and says which versions have ML-KEM or ML-DSA; OpenPGP key files and GnuPG keyboxes "
            "on disk; and SARIF in the common output format NIST's NCCoE proposes for discovery tools."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The dependencies source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "SARIF: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/SARIF.md",
        ],
    },
    S,
)
