"""Episode 14: what's new in 0.31.0 (developer and deploy keys, the GitLab security report, plant networks)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "14"
VERSION = "0.31.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Developer and deploy keys on GitHub and GitLab, GitLab security reports and a guide to plant networks.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Developers' SSH and GPG keys and deploy keys on GitHub
             and GitLab join the inventory, code findings show in GitLab merge requests, and there is a new
             guide to scanning plant networks.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We will go through each change, and where to read more.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `github` and `gitlab`", upto="| Platform |", name="git-hosts"),
        """Two new sources, github and gitlab, read through each platform's API every SSH key, SSH signing key
             and GPG key your developers have added, and every deploy key, with its usage, expiry and last use.
             The keys are read with the same code as SSH key files, so RSA and ECDSA keys are quantum-vulnerable
             and the hybrid ML-DSA key counts as post-quantum. That tells you how many RSA keys are left before
             you can require post-quantum ones.""",
        "Developer and deploy keys",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "With an administrator's token, `gitlab`", upto="Tested against", name="key-policy"),
        """With an administrator's token, the gitlab source also reads which key types the instance still
             accepts. If it allows DSA keys or RSA keys under 2048 bits, it gets a new finding, SSH key policy
             weak. Changing the rule does not remove keys already added, which is why each key is listed as
             well.""",
    )
)

S.append(
    seg(
        s.doc(D / "CI.md", "`-f gitlab-sast` writes", upto="## Other gates", name="gitlab-sast"),
        """For GitLab, a new output format, gitlab sast, writes GitLab's own security report. Code findings
             then show in the merge request's security widget at their file and line, and in the project's
             vulnerability report, the way SARIF works on GitHub. Each weak call is its own vulnerability with an
             id that stays the same from run to run, so GitLab keeps whether it was dismissed or confirmed.""",
        "GitLab security reports",
    )
)

S.append(
    seg(
        s.doc(D / "OT.md", "# Plant networks: OT and OPC UA", upto="## What OT is", name="ot"),
        """The OPC UA source came in the last release. This one adds a guide for the people who will use it:
             what OT is in IT terms, how OPC UA protects its traffic, what KeyCensus sends to a server, what the
             findings mean on a plant floor and how to scan a plant safely. Episode 13 of this series covers it
             in full.""",
        "Plant networks",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Developer and deploy keys: <code>type: github</code>, <code>type: gitlab</code>, "
                "<code>docs/COLLECTORS.md</code>",
                "GitLab security reports: <code>-f gitlab-sast</code>, <code>docs/CI.md</code>",
                "Plant networks: <code>docs/OT.md</code> and episode 13",
            ],
            name="next",
        ),
        """The core episodes of the series still apply; this release adds to them. Each change has its own
             page in the documentation, and the full notes are in the changelog.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-31-0",
        "title": f"KeyCensus training 14: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.31.0: developers' SSH and GPG keys and deploy keys from GitHub and GitLab, the GitLab "
            "instance's SSH key rules, a GitLab security report for merge requests, and a guide to plant networks "
            "and OPC UA."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Plant networks: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/OT.md",
        ],
    },
    S,
)
