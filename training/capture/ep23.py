"""Episode 23: what's new in 0.40.0 (read-only, with fix proposals)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "23"
VERSION = "0.40.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Read-only toward every system it scans. Fixes are proposed, for a person to make.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. KeyCensus is now read-only toward every system it scans.
             It reports, and for a few findings it writes down the fix. A person makes the change.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. The actions after approval are gone, and fix proposals take
             their place.""",
        "The changes",
    )
)

S.append(
    seg(
        s.points(
            "What was removed",
            [
                "<code>keycensus actions approve</code> and <code>run</code>, and approver keys",
                "The write credentials, and the AWS, Kubernetes and Vault kits for them",
                "An old <code>actions:</code> block is ignored, with a warning",
            ],
            name="removed",
        ),
        """Until this release, KeyCensus could turn on KMS key rotation or renew a cert-manager certificate,
             after a person signed the request. That is removed, with the approver keys, the write credentials
             and the deploy kits for them. A config that still has an actions block keeps working, and
             KeyCensus warns that the block is ignored.""",
        "Removed",
    )
)

S.append(
    seg(
        s.doc(D / "PROPOSALS.md", "# Fix proposals", upto="## The fixes", name="proposals"),
        """Fix proposals take their place. An agent or a person names a finding, and KeyCensus picks the fix
             and the target from the inventory, never from text. The proposal gives the commands, the command
             that checks the change took, and the permission the person needs. The next scan shows the
             proposal as cleared once the finding is gone.""",
        "Fix proposals",
    )
)

S.append(
    seg(
        s.points(
            "From an AI agent",
            [
                "<code>keycensus mcp --allow-proposals keycensus.yml</code> adds <code>propose_fix</code>",
                "The agent shows the commands; no tool runs them",
                "Planted text in a certificate or key label changes nothing",
            ],
            name="agent",
        ),
        """Over MCP, the propose fix tool is added only when you start the server with allow proposals. The
             agent can show you the commands, and no tool runs them. The test suite plants instructions in a
             certificate subject and a key description, and plays an agent that obeys. Nothing changes.""",
        "AI agents",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Turn proposals on with a <code>proposals:</code> block",
                "How it works: <code>docs/PROPOSALS.md</code>",
                "Tickets, webhooks and Dependency-Track work as before",
            ],
            name="next",
        ),
        """Turn proposals on with a proposals block, and read PROPOSALS dot M D for how it works. Tickets,
             webhooks and the Dependency-Track upload work as before. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-40-0",
        "title": f"KeyCensus training 23: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.40.0 is read-only toward every system it scans. The actions after approval are removed, "
            "and fix proposals take their place: the commands a person runs with their own credentials to turn "
            "on KMS key rotation or renew a cert-manager certificate, and the check that shows it took."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Fix proposals: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/PROPOSALS.md",
            "MCP: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/MCP.md",
        ],
    },
    S,
)
