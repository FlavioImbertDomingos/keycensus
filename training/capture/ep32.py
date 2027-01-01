"""Episode 32: what's new in 0.48.0 (what to fix, step by step, in the report and for an AI assistant).

It needs no running system: every command runs on the made-up servers of docs/examples.
"""

import subprocess
import sys

from common import EPISODES, REPO, WORK, Screens, seg, term_lines, write_episode

EP = "32"
VERSION = "0.48.0"
D = REPO / "docs"
OUT = WORK / "examples-out"


def run(*args):
    r = subprocess.run([sys.executable, "-m", "keycensus.cli", *args], capture_output=True, text=True, cwd=REPO,
                       check=False)  # fmt: skip
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout.replace(str(OUT), "out")


shown = run("merge", "docs/examples/server1", "docs/examples/server2", "-o", str(OUT / "all"))

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "What to fix, step by step, in the report and for an AI assistant.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. The report now opens with what to fix, in order. An AI
             assistant can read you the same list. And there is a page of examples you can run in a few minutes,
             with made-up servers.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.terminal(
            term_lines("keycensus merge docs/examples/server1 docs/examples/server2 -o out/all", shown),
            name="steps",
        ),
        """These are two small servers from the examples. There are six high findings, and they all say that an
             OpenSSL is too old. Before, you read six lines that looked the same. Now they are one step, with the
             five Docker images to update and the server each one is on.""",
        "One step, not six findings",
    )
)

S.append(
    seg(
        s.report(OUT / "all" / "report.html", "h2:What to fix", end="h2:At a glance", name="report-steps"),
        """The report has the details. Each image has its own line: the version it carries, the server, the container
             that uses it, and what to change. For a service in a Docker Compose file, the commands are there too.
             A database gets no commands. Its line says to back up first. KeyCensus runs none of this. You read a
             command, and you run it.""",
        "What to do for each image",
    )
)

S.append(
    seg(
        s.doc(
            D / "EXAMPLES.md",
            "## What should I fix first? Ask an AI assistant",
            upto="## What does NIST's 2027 date affect?",
            name="ask",
        ),
        """If you connect an AI assistant to KeyCensus, ask it what to fix first, and how. It calls a new tool, what to
             fix, and gets the same steps as the report. The assistant can explain them, but it can't run anything
             through KeyCensus.""",
        "Ask an assistant",
    )
)

S.append(
    seg(
        s.doc(
            D / "EXAMPLES.md",
            "# Examples: what KeyCensus can do for you",
            upto="## Is my website ready for post-quantum?",
            name="examples",
        ),
        """The examples page answers five questions. Is my website ready for post-quantum? What should I fix, and in
             what order? What does NIST's 2027 date affect? Each one has the command and what it prints.""",
        "The examples",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Five examples to run: <code>docs/EXAMPLES.md</code>",
                "Connecting an assistant: <code>docs/MCP.md</code>",
                "Everything that changed: <code>CHANGELOG.md</code>",
            ],
            name="next",
        ),
        """Start with EXAMPLES dot M D. MCP dot M D shows how to connect an assistant, and the changelog has the rest.
             That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-48-0",
        "title": f"KeyCensus training 32: What's new in {VERSION}",
        "description": (
            "The KeyCensus 0.48.0 report opens with what to fix, step by step: findings that repeat are one step, with "
            "what to do for each Docker image and the commands for a person to run. An AI assistant gets the same list "
            "over MCP, and a new page has five examples to run on made-up servers."
        ),
        "links": [
            "Examples: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/EXAMPLES.md",
            "AI assistants (MCP): https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/MCP.md",
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
        ],
    },
    S,
)
