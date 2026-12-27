"""Episode 27: the web UI, deciding together (owners, due dates, risk exceptions, the annual review).

The screens are the real pages, captured by docs/guide/make_ui_screens.py for the guide's module 17.
"""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "27"
IMG = REPO / "docs" / "guide" / "img"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, "The web UI: deciding together")
S = []

S.append(seg(
    s.title("KeyCensus training · Episode 27", "The web UI: deciding together",
            "Owners, due dates, risk exceptions with two approvers, and the annual review."),
    """The inventory tells you what exists. A migration also needs decisions only people can make: who owns
       each key, when each finding is due, which risk is accepted and until when. This episode shows the web
       UI where a team records those decisions, with roles, separation of duties, and every change in the
       audit log.""",
    "Welcome",
))  # fmt: skip

S.append(seg(
    s.points("What the UI changes", [
        "KeyCensus's own records: owners, due dates, retirements, exceptions, reviews",
        "Never a key store, a certificate or a setting",
        "Every change: a signed-in person, and an event in the audit log",
    ], name="rules"),
    """First, what it does not do. The web UI changes KeyCensus's own records and nothing else. It never
       touches a key store, a certificate or a setting. Every change needs a person signed in through your
       identity provider, and every change is an event in the audit log, with who made it and why.""",
    "The rules",
))  # fmt: skip

S.append(seg(
    s.doc(D / "WEB-UI.md", "## Roles", upto="## Records", name="roles"),
    """Turn it on with a ui block in the config, next to the OIDC sign-in. Four roles come from the groups in
       each person's sign-in. Viewers read. Owners act on the assets they own. The crypto team acts on any
       asset and assigns owners. Approvers approve exceptions, never their own, and sign off the annual
       review. API tokens can read the pages and change nothing.""",
    "Roles",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-overview.png", "overview", "The overview"),
    """After signing in, the overview shows what needs a decision: open, overdue and accepted findings,
       assets nobody owns, exceptions waiting for approval or expiring soon, and when the annual review was
       last signed off.""",
    "The overview",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-findings.png", "findings", "Findings, with status, due date and owner"),
    """Findings lists every finding with its status, its due date and its owner. The due date comes from the
       policy until someone sets another. Filter by status, by severity, or by any text, such as a zone.""",
    "Findings",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-assign.png", "assign", "The crypto team assigns an owner"),
    """Unclaimed lists the keys nobody owns. An owner can claim one, and the crypto team can assign one to a
       person or a group, with a note. From then on, triage plans and tickets name that owner first.""",
    "Owners",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-request.png", "request", "An owner requests a risk exception"),
    """Sometimes a finding cannot be fixed yet. Here the signing key is RSA 1024, and the HSM firmware that
       supports 2048-bit keys ships next quarter. The owner requests an exception: the reason, the
       compensating controls, and an expiry date, at most a year away.""",
    "Requesting an exception",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-exceptions-one-of-two.png", "one-of-two", "One approval of two"),
    """An approver opens the exceptions page. The requester never sees an Approve button on their own
       request, and the server refuses it even if they try. This is a high finding, so one approval is not
       enough: it shows one of two, and the same approver cannot approve it twice.""",
    "Two approvers",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-findings-accepted.png", "accepted", "Accepted until the expiry date"),
    """A second approver completes it. The finding now shows as accepted until its expiry date. It stays in
       the report, the CSV and SARIF, marked accepted with the reason and the approvers, so nothing is
       hidden. When the exception expires, the finding is open again, and the expiry is in the audit log.""",
    "Accepted, not hidden",
))  # fmt: skip

S.append(seg(
    s.image(IMG / "ui-review.png", "review", "The annual review, PCI DSS 12.3.3"),
    """Once a year, an approver signs off the cryptography review that PCI DSS requirement 12.3.3 asks for.
       The page shows today's numbers from the inventory. They write the scope and the plan, and sign it
       off. The overview then shows when the next review is due.""",
    "The annual review",
))  # fmt: skip

S.append(seg(
    s.points("Evidence for the assessor", [
        "<code>keycensus records export -c keycensus.yml</code>: every decision and its history",
        "<code>keycensus audit verify</code>: every change, in a hash chain",
        "SARIF: an accepted finding is a suppression, with its reason and approvers",
    ], name="evidence"),
    """For the assessor, records export writes every decision and its history, and audit verify checks the
       chain of every change. In SARIF, an accepted finding is a suppression with its reason and approvers,
       so code-scanning tools show it as dismissed, not fixed.""",
    "Evidence",
))  # fmt: skip

S.append(seg(
    s.points("Where to go next", [
        "The guide, module 17: every step, with these pages",
        "<code>docs/WEB-UI.md</code>: the roles, the rules and the tests",
        "Turn it on: a <code>ui:</code> block and <code>serve.auth.oidc</code>",
    ], name="next"),
    """Module 17 of the guide walks through every step with these pages, and WEB-UI dot M D has the roles,
       the rules and the tests behind them. To try it, add a ui block and OIDC sign-in to your config. That's
       all for this episode.""",
    "Summary",
))  # fmt: skip

s.close()
write_episode(s, {
    "slug": "web-ui-deciding-together",
    "title": "KeyCensus training 27: The web UI, deciding together",
    "description": (
        "The KeyCensus web UI: record who owns each key, when each finding is due, and which risks are accepted "
        "until when, with roles from your identity provider, two approvers for critical and high exceptions, "
        "expiry, the annual PCI DSS 12.3.3 review, and every change in the audit log."
    ),
    "links": [
        "Web UI: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/WEB-UI.md",
        "Training guide: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/KeyCensus-training-guide.pdf",
    ],
}, S)  # fmt: skip
