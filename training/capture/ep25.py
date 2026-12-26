"""Episode 25: what's new in 0.42.0 (agents and a central server)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "25"
VERSION = "0.42.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "An agent in each network zone, and one central server that merges their signed results.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. A scan run from one network zone sees that zone only.
             Now an agent in each zone scans it and pushes the result out, and one central server merges the
             results into one inventory.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry: the agent, the server, and a new CI job that runs them
             across network namespaces.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "AGENT-SERVER.md", "## Rules", upto="## The parts", name="rules"),
        """Six rules shape it. Agents only connect out, so no zone needs a new inbound firewall rule. The
             server answers with a status code and nothing else, so it can never tell an agent what to scan.
             Every result is signed by the agent's own key. An agent reports only its own sources. And an agent
             that stops reporting never makes a key disappear or a finding close.""",
        "The rules",
    )
)

S.append(
    seg(
        s.points(
            "Set it up",
            [
                "<code>keycensus keygen --out pci-east</code> on the agent's host",
                "<code>keycensus server agents add pci-east --key pci-east.pub.pem --sources ...</code>",
                "<code>keycensus server run -c server.yml</code>",
                "<code>keycensus agent -c agent.yml</code> in each zone",
            ],
            name="setup",
        ),
        """Make a key pair on the agent's host: Ed25519 and ML-DSA 65, as for signed manifests. Register the
             agent on the server with its public key and the sources it may report. Run the server, then the
             agent in each zone. The server serves the merged report, CBOM and metrics, as serve does.""",
        "Set it up",
    )
)

S.append(
    seg(
        s.doc(D / "AGENT-SERVER.md", "## What the server checks, in order", upto="### Replay", name="checks"),
        """Each pushed result goes through these checks, in order. The size, the agent, both signatures, the
             server's own name, a sequence number higher than the last, the clock, and the sources. A result
             that fails any of them changes nothing, and the refusal goes in the audit log.""",
        "The checks",
    )
)

S.append(
    seg(
        s.points(
            "Tested across network namespaces",
            [
                "A server and two agents, each zone refusing inbound connections",
                "Replays, a changed byte, another server's name, a stolen source",
                "Revocation, an outage of three runs, a restart, oversized results",
            ],
            name="ci",
        ),
        """A new CI job runs a server and two agents in separate network namespaces, each zone dropping every
             new inbound connection. It checks a replayed result, one changed byte, a result for another server,
             one agent claiming another's source, revocation, an outage, a restart and oversized results.""",
        "Tested",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "How it works: <code>docs/AGENT-SERVER.md</code>",
                "The guide, module 12: several network zones",
                "Next: retention, backup and restore, and a measured scale limit",
            ],
            name="next",
        ),
        """AGENT-SERVER dot M D has every rule and the test that checks it, and module 12 of the guide walks
             through the setup. Next come retention, backup and restore, and a measured scale limit. That's all
             for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-42-0",
        "title": f"KeyCensus training 25: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.42.0 adds an agent for each network zone and a central server. Agents only connect "
            "out and sign every result with Ed25519 and ML-DSA-65; the server takes results only from "
            "registered agents, for their own sources, and keeps a silent agent's keys in the inventory."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Agents and server: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/AGENT-SERVER.md",
        ],
    },
    S,
)
