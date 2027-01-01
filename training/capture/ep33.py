"""Episode 33: what's new in 0.49.0 (a page for the board, and the vendors who have not answered).

It needs no running system: every command runs on the made-up servers of docs/examples.
"""

import subprocess
import sys

from common import EPISODES, REPO, WORK, Screens, seg, term_lines, write_episode

EP = "33"
VERSION = "0.49.0"
D = REPO / "docs"
OUT = WORK / "board-out"


def run(*args):
    r = subprocess.run([sys.executable, "-m", "keycensus.cli", *args], capture_output=True, text=True, cwd=REPO,
                       check=False)  # fmt: skip
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout.replace(str(OUT), "out")


run("merge", "docs/examples/server1", "docs/examples/server2", "-o", str(OUT / "all"))
ASK = "docs/examples/vendors.yml -o out/board"
(OUT / "board" / "board.json").unlink(missing_ok=True)  # a page with no earlier numbers, whenever this is recorded
shown = run("board", "-i", str(OUT / "all" / "inventory.json"), "--vendors", "docs/examples/vendors.yml",
            "-o", str(OUT / "board"), "--as-of", "2027-01-04")  # fmt: skip

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "A page for the board, and the vendors who have not answered.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. There is a new page for people who decide and don't read
             findings. And there is a list you keep of the vendors only they can answer for.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(D / "BOARD.md", "## The vendor list", upto="### Two dates, and the earlier one counts", name="vendors"),
        """Some answers can't come from a scan, such as what signs the firmware of a device. So you keep a short file,
             vendors dot yaml. For each vendor it has one person's name, how many devices you have, the day you asked,
             the last day to give notice on the contract, and how long a replacement takes. KeyCensus reads this file.
             It never changes it, and it sends nothing to a vendor.""",
        "The vendor list",
    )
)

S.append(
    seg(
        s.terminal(
            term_lines(f"keycensus board -i out/all/inventory.json --vendors {ASK}", shown),
            name="board",
        ),
        """This command makes the page from your scan and that file. These servers and vendors are made up. Each vendor
             has two dates: the contract notice, and the day a replacement would have to start. The earlier one is the
             deadline. The first vendor's has already passed, because a replacement takes eighteen months.""",
        "One command",
    )
)

S.append(
    seg(
        s.report(OUT / "board" / "board.html", "h1", end="footer", name="page"),
        """This is the page. It opens with what you don't know yet, as a number of its own. While that number is large,
             the others are minimums. Then come the facts, the decisions to take, and the vendors with the earliest
             deadline first. A vendor that hasn't answered counts as unknown, never as fine. Make the page in the same
             folder every month, and it shows whether the number goes down.""",
        "The page",
    )
)

S.append(
    seg(
        s.doc(D / "BOARD.md", "### A question to send", upto="## Ask an assistant", name="question"),
        """If you haven't asked your vendors yet, the documentation has a short question you can send. Ask for each model
             and firmware version, and ask what signs the firmware, because a scan of the network can't see that.""",
        "What to ask a vendor",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The page and the vendor list: <code>docs/BOARD.md</code>",
                "An example to run: <code>docs/EXAMPLES.md</code>",
                "Everything that changed: <code>CHANGELOG.md</code>",
            ],
            name="next",
        ),
        """Start with BOARD dot M D. An AI assistant connected to KeyCensus can give you the same numbers too. That's all
             for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-49-0",
        "title": f"KeyCensus training 33: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.49.0 makes one page for a board: what is not known yet, what NIST's dates affect, and what to "
            "decide. A vendor list with one owner and two dates per vendor shows who has not answered and by when a "
            "replacement has to start."
        ),
        "links": [
            "The board page: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/BOARD.md",
            "Examples: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/EXAMPLES.md",
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
        ],
    },
    S,
)
