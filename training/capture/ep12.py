"""Episode 12: what's new in 0.30.0 (crypto-agility, the CNSA 2.0 pack, OPC UA servers, the merge request gate)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "12"
VERSION = "0.30.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Crypto-agility, the CNSA 2.0 pack, OPC UA servers and a quantum gate for merge requests.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Four changes: whether swapping an application's
             algorithms is a code change or a configuration change, a policy pack for the NSA's CNSA 2.0, OPC UA
             servers on plant networks, and a gate that stops a merge request from adding quantum exposure.""",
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
        s.doc(
            D / "CODE-ANALYSIS.md",
            "## Where the algorithm comes from",
            upto="`configuration` is an unresolved",
            name="agility",
        ),
        """Every crypto call the code source finds now records where its algorithm comes from: written at the
             call, a named constant, configuration read at run time, or not known. The migration plan adds
             those up for each application into a verdict. If the algorithms are set in the code, moving to
             post-quantum algorithms needs a release; if they are read from configuration, it needs a
             deployment, once the libraries support them.""",
        "Crypto-agility",
    )
)

S.append(
    seg(
        s.doc(D / "POLICY.md", "### CNSA 2.0", upto="The dates per kind of system", name="cnsa"),
        """For national security systems and the companies that supply them, the cnsa pack grades every key,
             certificate, endpoint and algorithm in code against the NSA's CNSA 2.0 suite and the CNSA 1.0
             floor. An algorithm in neither suite is medium, a CNSA 1.0 one is low, and both become high after
             the year by which that kind of system must use CNSA 2.0 only. You declare the kind with a tag on a
             source or on an application.""",
        "The CNSA 2.0 pack",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `opcua`", upto="Sign-only endpoints", name="opcua"),
        """The new opcua source reads OPC UA servers on plant networks. It asks each server for its list of
             endpoints, which any client may do, and records the security policies and modes, the kinds of
             sign-in and the server certificate, without a session or a sign-in. Servers that accept no
             security, offer the deprecated policies or take passwords in the clear get high findings.""",
        "OPC UA servers",
    )
)

S.append(
    seg(
        s.doc(D / "CI.md", "# KeyCensus in CI", upto="With `--baseline`", name="ci-gate"),
        """The last change is for merge requests. Scan against the main branch's last inventory, and fail
             on new rule stops a change that adds a finding of a rule you name, such as quantum vulnerable,
             whatever its severity. Fail on quantum increase stops one that adds quantum-vulnerable crypto calls
             in code. The scan writes review dot md, a short summary to post on the merge request, and the CI
             guide has the GitHub Actions and GitLab jobs.""",
        "A quantum gate per merge request",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Crypto-agility: <code>docs/CODE-ANALYSIS.md</code> and <code>keycensus pqc-plan</code>",
                "CNSA 2.0: <code>--policy cnsa</code>, <code>docs/POLICY.md</code>",
                "OPC UA: <code>type: opcua</code>, <code>docs/COLLECTORS.md</code>",
                "Merge requests: <code>docs/CI.md</code>",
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
        "slug": "whats-new-in-0-30-0",
        "title": f"KeyCensus training 12: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.30.0: crypto-agility per application (code or configuration change), the NSA CNSA 2.0 "
            "policy pack, OPC UA servers on plant networks, and a quantum gate for merge requests with review.md."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "CI guide: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/CI.md",
        ],
    },
    S,
)
