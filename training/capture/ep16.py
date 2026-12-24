"""Episode 16: what's new in 0.33.0 (how commits and tags are signed: the git source)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "16"
VERSION = "0.33.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "How each repository signs its commits and tags, and with which keys.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. A new source, git, shows how your repositories sign
             their history: which commits are signed, with which kind of key, and how that changes month by
             month as teams move toward post-quantum signing.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. The main change is the new source; the rest is tests and
             training.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `git`", upto="For each repository there is", name="formats"),
        """Point the git source at local clones or mirrors, a repository or a folder of them, and choose how far
             back to count. git writes signatures in three formats, and each names the signer's key: OpenPGP
             gives the algorithm, hash and fingerprint, SSH carries the whole key, including the hybrid ML-DSA
             key, and X.509 signatures from Sigstore's git sign tool carry the signer's certificate.""",
        "Three signature formats",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "For each repository there is", upto="Signatures are described", name="assets"),
        """Each repository gets counts of signed and unsigned commits, by format and by algorithm, and the same
             counts month by month, which is what shows a move from RSA to ML-DSA. Each signing key becomes an
             asset with the repositories, commits and tags it signed, and keys in an allowed signers file are
             listed even if they never signed. Two new rules flag SHA-1 signatures and repositories that sign
             some commits but not others.""",
        "What you get",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "Signatures are described, not verified", upto="## `ct`", name="safety"),
        """Signatures are described, not verified, and git runs read-only: it never fetches, changes a branch or
             runs a hook, and the source needs no network and no credentials. A shallow clone shows only the
             commits it has, so point it at full mirrors or CI clones.""",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The source: <code>type: git</code>, <code>paths:</code>, <code>since:</code>, "
                "in <code>docs/COLLECTORS.md</code>",
                "The rules: <code>git-signature-weak-hash</code>, <code>git-commits-unsigned</code>",
                "The keys developers add on the platforms: <code>type: github</code>, <code>type: gitlab</code>",
            ],
            name="next",
        ),
        """Together with the GitHub and GitLab sources, this gives you both sides of developer signing: the
             keys people add on the platform, and the keys that actually sign the history.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-33-0",
        "title": f"KeyCensus training 16: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.33.0: a git source that shows how each repository signs its commits and tags (OpenPGP, "
            "SSH including the hybrid ML-DSA key, X.509 from gitsign), month by month, with one asset per signing "
            "key and rules for SHA-1 signatures and unsigned commits."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The git source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
        ],
    },
    S,
)
