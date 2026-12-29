"""Episode 29: what's new in 0.45.0 (code analysis measured on real repositories, local variables followed)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "29"
VERSION = "0.45.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "The code scan measured on 24 open-source repositories, and local variables followed.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Until now, the code scan's accuracy came from a small set of
             files written together with it. This release measures it on real code that nobody wrote for KeyCensus,
             and publishes every label behind the numbers.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry: the measurement, and the changes to the scan that it led to.""",
        "The changes",
    )
)

S.append(
    seg(
        s.points(
            "How it was measured",
            [
                "24 open-source repositories, four per language, each pinned to a commit",
                "Split at random before labelling: two to improve the scan on, two held out",
                "3,366 lines labelled, each with its reason, in <code>tests/fixtures/code-real</code>",
            ],
            name="method",
        ),
        """Twenty-four public repositories, four per language, each pinned to a commit. Before anything was
             labelled, each language's four were split at random: two to improve the scan on, and two held out,
             which were only measured. Every line the scan reports was labelled, and so was every candidate line
             in a random sample of files: three thousand three hundred and sixty-six lines, each with its reason.""",
        "The method",
    )
)

S.append(
    seg(
        s.doc(D / "CODE-ANALYSIS.md", "### On real repositories", upto="A result is a file", name="table"),
        """This is the table for the held-out repositories. Across all of them, the scan finds half the crypto
             calls, and nine in ten of those in the APIs it covers, with ninety-one percent of what it reports
             correct. Before this release, on the same repositories, recall was forty-two percent. The ranges in
             brackets are ninety-five percent intervals: with tens of uses per language, they are wide.""",
        "The numbers",
    )
)

S.append(
    seg(
        s.doc(D / "CODE-ANALYSIS.md", "### Local variables", name="locals"),
        """The main change to the scan: a call whose algorithm is a local variable is read with every value its
             function gives it, one per branch of a switch, or either side of a conditional. If the variable is a
             parameter or a field, or is ever given something else, the call stays in the list of calls the scan
             could not read. The table lists the other cases each language now reads.""",
        "Local variables",
    )
)

S.append(
    seg(
        s.points(
            "What it still misses",
            [
                "Mostly APIs it does not read yet: JOSE libraries, key derivation, HMAC classes",
                "False results found on held-out code, left for the next round",
                "Labels made with an AI assistant; a second reader is checking a random sample",
            ],
            name="limits",
        ),
        """Most of the calls it misses are in APIs it does not read yet: JOSE libraries, key derivation and HMAC
             classes. They are in the labels, so the gap is measured. The false results found on held-out code are
             left for the next round, to be measured on repositories not yet seen. And the labels were made with an
             AI assistant: a second reader is now checking a random sample, and the disagreement rate will be
             published next to the table.""",
        "The limits",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The table and the method: <code>docs/CODE-ANALYSIS.md</code>",
                "Every label and its reason: <code>tests/fixtures/code-real/labels</code>",
                "Score it yourself: <code>python tests/code_accuracy_real.py</code>",
            ],
            name="next",
        ),
        """CODE-ANALYSIS dot M D has the table and the method. Every label and its reason is in the repository,
             so any of them can be checked or disputed, and one command fetches the repositories and scores the
             scan again. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-45-0",
        "title": f"KeyCensus training 29: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.45.0 measures its code scan on 24 open-source repositories pinned to a commit, with 3,366 "
            "labelled lines and a held-out split: half the crypto calls found, nine in ten on covered APIs, at 91% "
            "precision. The scan now follows local variables to the values their function assigns."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Code analysis: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/CODE-ANALYSIS.md",
        ],
    },
    S,
)
