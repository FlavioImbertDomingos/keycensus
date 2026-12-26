"""Episode 24: what's new in 0.41.0 (HSM readiness for post-quantum)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "24"
VERSION = "0.41.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Which HSM partitions can do post-quantum cryptography today, and where each key came from.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. The PKCS#11 collector now answers two questions a
             post-quantum migration plan asks about every HSM: can this partition do post-quantum cryptography
             today, and was each key made inside it.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. Each token is now an asset of its own, there is one new
             rule, and each key records where it came from.""",
        "The changes",
    )
)

S.append(
    seg(
        s.points(
            "Each HSM partition",
            [
                "Firmware and hardware versions, the PKCS#11 library and its version",
                "Post-quantum mechanisms offered: ML-KEM, ML-DSA, SLH-DSA, HSS, XMSS",
                "Shown as <code>PQC: ML-KEM, ML-DSA</code> or <code>PQC: none</code> in the report",
                "A CycloneDX <code>device</code> in the CBOM, its version the firmware",
            ],
            name="token",
        ),
        """Each partition becomes an asset, named for its label, model and firmware. KeyCensus reads the
             firmware, hardware and library versions, and asks the token for its mechanism list. The PKCS#11
             3.2 values tell it which post-quantum mechanisms the token offers. The report shows them per
             partition, and the CBOM lists each partition as a device whose version is its firmware.""",
        "Each partition",
    )
)

S.append(
    seg(
        s.points(
            "hsm-no-pqc-mechanisms",
            [
                "A partition that offers no post-quantum mechanism",
                "The detail names the model, the firmware and how many RSA and EC keys it holds",
                "A module that will not list its mechanisms is unknown, and gets no finding",
            ],
            name="rule",
        ),
        """A partition that offers none gets a new finding, hsm no pqc mechanisms. Its RSA and elliptic-curve
             keys cannot be replaced in place, so the upgrade has to be planned with the vendor. If the module
             refuses to list its mechanisms, KeyCensus says unknown, never none.""",
        "The new rule",
    )
)

S.append(
    seg(
        s.points(
            "Where each key came from",
            [
                "<code>generated_on_token</code>: CKA_LOCAL",
                "<code>never_extractable</code> and <code>always_sensitive</code>",
                "ML-KEM, ML-DSA and SLH-DSA keys on the token are read too",
            ],
            name="origin",
        ),
        """Each key now records whether it was generated on the token, and whether it has never left it. A
             key with all three flags true was made inside the HSM and stayed there, which is the evidence an
             auditor asks for. Post-quantum keys on the token are read too, with their parameter set.""",
        "Key origin",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Scan your HSMs again: no new setting is needed",
                "How it works: <code>docs/COLLECTORS.md</code>, the pkcs11 section",
                "Ask the vendor about any partition that shows <code>PQC: none</code>",
            ],
            name="next",
        ),
        """There is nothing to configure: scan your HSMs again and the partitions appear. The pkcs11
             section of COLLECTORS dot M D has the details. For any partition that shows none, the next step
             is a question to the vendor. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-41-0",
        "title": f"KeyCensus training 24: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.41.0 reads HSM readiness for post-quantum cryptography: each PKCS#11 partition's "
            "firmware and library versions and the post-quantum mechanisms it offers, a finding for a "
            "partition with none, and whether each key was generated on the HSM and never left it."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Collectors: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
        ],
    },
    S,
)
