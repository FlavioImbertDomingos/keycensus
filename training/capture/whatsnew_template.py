"""A "What's new in 0.x" episode: copy to the next free epNN.py, set EP and VERSION, and write the segments.

Each feature gets a screen and a paragraph. Use the same kinds of screens as the core episodes:

    s.doc(REPO / "docs/COLLECTORS.md", "## `newsource`")            a documentation section
    s.terminal(term_lines(cmd, work("file.txt")), cmd=...)         output the estate step kept (add it to
                                                                   estate/run.py first)
    s.report(FULL, "h2:Section", end="h2:Next")                    a part of the report
    s.points("Heading", ["...", "..."])                            a slide

The CHANGELOG section for the version is the first screen, so the episode always matches it.
"""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "12"
VERSION = "0.28.0"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new", f"What's new in KeyCensus {VERSION}", "The changes in this release."
        ),
        f"""This is what changed in KeyCensus {VERSION}. Each part shows one change, and where to read more.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We will go through the changes that affect how you use it.""",
        "The changes",
    )
)

# One segment per feature, for example:
# S.append(seg(s.doc(REPO / "docs/COLLECTORS.md", "## `newsource`", name="newsource"),
#              """The new source reads ...""", "New source"))

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The core episodes still apply; this release adds to them",
                "Full notes: <code>CHANGELOG.md</code>",
            ],
            name="next",
        ),
        """The core episodes of the series still apply; this release adds to them. The full notes are in the
        changelog.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": f"whats-new-in-{VERSION.replace('.', '-')}",
        "title": f"KeyCensus: What's new in {VERSION}",
        "description": f"The changes in KeyCensus {VERSION}, shown on real screens.",
        "links": ["Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md"],
    },
    S,
)
