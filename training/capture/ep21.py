"""Episode 21: what's new in 0.38.0 (CBOMs from other tools)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "21"
VERSION = "0.38.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "CBOMs other tools write, read into the inventory and graded by the same policy.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Scanners, build plugins and vendors publish
             cryptography bills of materials. KeyCensus can now read them, so what other tools found goes
             through the same policy and the same migration plan as everything else.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry: a new source, a change to how certificates are matched, and a
             fix to KeyCensus's own CBOM output.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `cbom`", upto="The algorithms that make up", name="cbom"),
        """The new source reads CycloneDX 1.6 and 1.7 CBOMs, from files or folders. Certificates, keys and
             protocols become assets, and so do the algorithms a code scanner found, with their call sites.
             Each asset says which file and which tool it came from. Key values are never kept.""",
        "The cbom source",
    )
)

S.append(
    seg(
        s.points(
            "Graded, not flooded",
            [
                "Algorithms behind a certificate or cipher suite are graded through it",
                "One OpenSSL configuration with 230 algorithms: one protocol asset",
                "The CBOM's own vulnerabilities are left out: the policy makes the findings",
            ],
            name="graded",
        ),
        """A CBOM can list hundreds of algorithms behind one configuration file. KeyCensus grades them through
             the certificate or protocol that uses them, so the inventory shows the things you would change, and
             the findings come from your policy, not from the other tool.""",
    )
)

S.append(
    seg(
        s.points(
            "Counted once",
            [
                "Most CBOMs list certificates without a fingerprint",
                "Same public key, names and validity: the same certificate",
                "A CBOM of an estate KeyCensus also scans does not double the count",
            ],
            name="identity",
        ),
        """Most CBOMs leave out certificate fingerprints. A certificate another tool listed is now matched to
             the one KeyCensus finds itself when the public key, the names and both validity dates agree, so an
             estate scanned both ways is not counted twice.""",
        "Identity",
    )
)

S.append(
    seg(
        s.points(
            "Tested against a real tool",
            [
                "CBOMkit-theia, built in CI, scans a folder of keys and certificates",
                "Its CBOM must match what the files source finds in the same folder",
                "KeyCensus's own CBOM reads back field by field, in 1.6 and 1.7",
            ],
            name="tested",
        ),
        """In CI, the CBOMkit theia scanner is built from source and run on a folder of fresh keys and
             certificates. Its CBOM must match what KeyCensus finds in the same folder, certificate by
             certificate. KeyCensus's own CBOM also reads back without a difference.""",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Add a <code>cbom</code> source with <code>paths:</code> to the CBOMs you have",
                "The source: <code>docs/COLLECTORS.md</code>, under <code>cbom</code>",
                "Matching: <code>docs/IDENTITY.md</code>",
            ],
            name="next",
        ),
        """Point a cbom source at the CBOMs your other tools and vendors give you, and they join the inventory.
             That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-38-0",
        "title": f"KeyCensus training 21: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.38.0: a cbom source reads CycloneDX 1.6 and 1.7 CBOMs other tools write (certificates, "
            "keys, protocols, code findings, cryptography libraries) and grades them by the same policy; "
            "certificates without a fingerprint are matched by public key, names and validity."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The cbom source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Identity: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/IDENTITY.md",
        ],
    },
    S,
)
