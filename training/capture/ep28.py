"""Episode 28: what's new in 0.44.0 (the web UI with roles)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "28"
VERSION = "0.44.0"
D = REPO / "docs"
IMG = D / "guide" / "img"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "A web UI where people record owners, due dates and risk exceptions.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. The inventory says what exists. This release adds a web
             UI where people record the decisions about it: who owns each key, when each finding is due, and
             which risks are accepted, by whom and until when.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. The UI changes KeyCensus's own records only. It never touches
             a key store, a certificate or a setting.""",
        "The changes",
    )
)

S.append(
    seg(
        s.image(IMG / "ui-overview.png", "overview", "The overview"),
        """Turn it on with a ui block and OIDC sign-in, in keycensus serve or on the central server. Roles come
             from the groups in each person's sign-in: viewers read, owners act on what they own, the crypto team
             assigns owners, and approvers approve.""",
        "The UI",
    )
)

S.append(
    seg(
        s.image(IMG / "ui-exceptions-one-of-two.png", "approvals", "Separation of duties"),
        """Nobody approves their own request. Critical and high exceptions need two different approvers, and
             every exception expires, at most a year out. When it does, the finding is open again.""",
        "Approvals",
    )
)

S.append(
    seg(
        s.points(
            "In every output",
            [
                "Findings carry a status: open, overdue or accepted, with a due date",
                "SARIF: an accepted finding is a suppression with its reason and approvers",
                "<code>keycensus records export</code>: every decision and its history",
            ],
            name="outputs",
        ),
        """Findings now carry a status and a due date in the report, the JSON and the CSV. In SARIF an accepted
             finding is a suppression, with its reason and approvers. Records export writes every decision for
             an assessor, and every change is in the audit log. Without a ui block, nothing changes.""",
        "Outputs",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Step by step: module 17 of the guide, and episode 27",
                "How it works: <code>docs/WEB-UI.md</code>",
                "Retiring a key opens a ticket through <code>tickets:</code>; a person retires it",
            ],
            name="next",
        ),
        """Module 17 of the guide and episode 27 walk through every step. WEB-UI dot M D has the roles, the
             rules and the tests behind them. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-44-0",
        "title": f"KeyCensus training 28: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.44.0 adds a web UI with roles: owners, due dates, retirements through a ticket, risk "
            "exceptions that expire and need two approvers for critical and high findings, and the annual PCI DSS "
            "12.3.3 review, with every decision in the audit log and in SARIF, CSV and JSON outputs."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Web UI: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/WEB-UI.md",
        ],
    },
    S,
)
