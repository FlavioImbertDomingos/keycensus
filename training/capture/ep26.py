"""Episode 26: what's new in 0.43.0 (server operations)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "26"
VERSION = "0.43.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Running the central server: history, verification, backup and a measured limit.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. The central server from 0.42 now keeps its history,
             can prove what it stores, can be backed up while it runs, and has a scale limit that was measured.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. It also fixes the server's audit log, which broke its own hash
             chain in 0.42.""",
        "The changes",
    )
)

S.append(
    seg(
        s.points(
            "History",
            [
                "Every accepted result is kept, with its signatures, for <code>retention</code> (90 days)",
                "<code>keycensus server inventory --at 2027-01-31T00:00Z</code>",
                "The report and CBOM as the estate was on that date",
            ],
            name="history",
        ),
        """The server now keeps every result an agent sends, with the signatures it arrived with, for ninety
             days by default. Server inventory with a date rebuilds the report and the CBOM as the estate was
             then, which is what an assessor asks for when they pick a date.""",
        "History",
    )
)

S.append(
    seg(
        s.points(
            "Verify, back up, restore",
            [
                "<code>keycensus server verify</code>: every stored result, and the key that signed it",
                "<code>keycensus server backup</code> while the server runs",
                "<code>keycensus server restore --force</code> with the server stopped",
            ],
            name="ops",
        ),
        """Server verify checks every stored result against its signatures, and against the audit log, so a
             result swapped in the database together with its key is caught. Backup copies the state while
             agents keep pushing. Restore puts a copy back, with the server stopped.""",
        "Verify and back up",
    )
)

S.append(
    seg(
        s.doc(D / "AGENT-SERVER.md", "## Scale", upto="## Audit events", name="scale"),
        """Here is the measured limit. Fifty agents and a hundred thousand assets rebuild in about half a
             minute with two gigabytes of memory. At that size the HTML report is too large for a browser, so
             use the CBOM, the inventory JSON or the metrics. A CI job repeats the measurement on every change.""",
        "Scale",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "How it works: <code>docs/AGENT-SERVER.md</code>",
                "A 0.42 server's audit log: keep it, and start a new file",
                "Next: the web UI with roles",
            ],
            name="next",
        ),
        """AGENT-SERVER dot M D has every command and the measurements. If you ran a 0.42 server, keep its
             audit log as it is and start a new file. Next comes the web UI with roles. That's all for this
             release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-43-0",
        "title": f"KeyCensus training 26: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.43.0 adds server operations: every agent result kept with its signatures for a "
            "retention period, the inventory as of a past date, verification of stored results against the "
            "audit log, backup while running and restore, and a measured limit of 100,000 assets."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Agents and server: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/AGENT-SERVER.md",
        ],
    },
    S,
)
