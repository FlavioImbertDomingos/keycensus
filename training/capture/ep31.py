"""Episode 31: what's new in 0.47.0 (NIST's new dates, and several scans in one report).

The merge this episode shows needs no running system: it scans two folders of the test fixtures as two servers and
merges the results, so the episode draws it itself.
"""

import subprocess
import sys

from common import EPISODES, REPO, WORK, Screens, seg, term_lines, write_episode

EP = "31"
VERSION = "0.47.0"
D = REPO / "docs"
OUT = WORK / "merge-out"
PARTS = {"web1": REPO / "tests" / "fixtures" / "cbom" / "estate", "web2": REPO / "tests" / "fixtures" / "capture"}


def run(*args):
    r = subprocess.run([sys.executable, "-m", "keycensus.cli", *args], capture_output=True, text=True, cwd=REPO,
                       check=False)  # fmt: skip
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout.replace(str(OUT), "out")


OUT.mkdir(parents=True, exist_ok=True)
for name, folder in PARTS.items():
    kind = "capture" if name == "web2" else "files"
    (OUT / f"{name}.yml").write_text(f"sources:\n  - name: {kind}\n    type: {kind}\n    paths: [{folder}]\n")
    run("scan", "-c", str(OUT / f"{name}.yml"), "-o", str(OUT / name), "-f", "json")
shown = run("merge", f"web1={OUT / 'web1'}", f"web2={OUT / 'web2'}", "-o", str(OUT / "all"))

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "NIST's new post-quantum dates, and several scans in one report.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. NIST moved its post-quantum dates closer at the end of
             December 2026, and KeyCensus now uses the new ones. There is a new command, merge, which puts several
             scans in one report. And the Ansible playbook has the fixes from its first run on a real server.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. The new dates come first, with the rules that changed because of
             them. Then the merge command and the fixes.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "PQC-TIMELINE.md", "## NIST's dates per algorithm", name="dates"),
        """These are the new dates. Small elliptic curves, such as P-256 and Ed25519, are deprecated now, and NIST
             allows no new use of them after 2027. RSA and the larger curves have until the end of 2032. Checking old
             signatures stays allowed, and so does a small curve inside a hybrid with a post-quantum algorithm. So
             KeyCensus now grades a key on a small curve as medium, not low. If your pipeline fails on medium
             findings, expect it to notice.""",
        "The new dates",
    )
)

S.append(
    seg(
        s.doc(D / "DIFF.md", "## Several scans in one report", upto="## Example output", name="merge-doc"),
        """Merge takes the inventory dot json file of each scan, reads all of it, and applies the policy again. It scans
             nothing. Each source is named after the part it came from, so you can tell two servers apart. The
             combined report has every asset and every finding its parts have.""",
        "How merge works",
    )
)

S.append(
    seg(
        s.terminal(
            term_lines("keycensus merge web1=out/web1 web2=out/web2 -o out/all", shown),
            name="merge",
        ),
        """Here it is on two small scans. It says how many scans and sources went in, then gives the same plain summary
             a scan does: what to fix now, what to plan, and what could not be checked.""",
        "A merge",
    )
)

S.append(
    seg(
        s.doc(REPO / "deploy" / "ansible" / "README.md", "## If it stops", name="ansible-stops"),
        """The Ansible playbook now builds its combined report this way. If it says no inventory was parsed, pass your
             inventory file with dash i. And if the server has a website under another name, list both names, or
             only the server's own name is checked from outside.""",
        "The playbook",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "NIST's dates and what uses them: <code>docs/PQC-TIMELINE.md</code>",
                "Merging scans: <code>docs/DIFF.md</code>, Several scans in one report",
                "The playbook and every setting: <code>deploy/ansible/README.md</code>",
            ],
            name="next",
        ),
        """PQC-TIMELINE dot M D has the dates, DIFF dot M D has the merge command, and the playbook's README has every setting. That's all for this
             release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-47-0",
        "title": f"KeyCensus training 31: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.47.0 uses NIST's post-quantum dates of 30 December 2026: P-256 and Ed25519 until the end of "
            "2027, RSA and larger curves until the end of 2032. It adds keycensus merge: several scans' inventories in one report, with every asset and "
            "finding the parts have. The Ansible playbook uses it for its combined report, and has the fixes from its "
            "first run on a real server."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Merging scans: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/DIFF.md",
            "Ansible playbook: https://github.com/FlavioImbertDomingos/keycensus/tree/main/deploy/ansible",
        ],
    },
    S,
)
