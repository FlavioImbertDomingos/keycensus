"""Episode 7: reading the report, section by section."""

from common import EPISODES, FULL, SAMPLE, Screens, seg, write_episode

EP = "07"
s = Screens(EPISODES / EP / "screens", EP, "Episode 7 · Reading the report")
S = []
F = FULL


def r(start, end=None, height=1000, name="r", **kw):
    return s.report(F, start, end=end, height=height, name=name, width=1100, **kw)


S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 7",
            "Reading the report",
            "Every section of report.html, top to bottom, and what to do with each one.",
        ),
        """The HTML report is the output most people will see. In this episode we read it from top to
             bottom, using the demo estate plus a source code repository, an application server's libraries and
             a CMDB export, so every section has something in it. It is one self-contained file: you can email
             it, archive it as evidence, or open it from keycensus serve.""",
        "Welcome",
    )
)

S.append(
    seg(
        r("h2:Executive summary", "h2:What to fix", name="summary"),
        """At the top, the executive summary, written for someone who will read only this. First, the
             problems to fix now: the critical and high findings that are yours to fix, with the worst named.
             Plan ahead, the post-quantum paragraph. Already done, what is in good shape. And Checked, which says
             whether every source was scanned in full. If one was not, it says so here in the first box, and
             the report calls itself incomplete.""",
        "Executive summary",
    )
)

S.append(
    seg(
        r("h2:What to fix", None, height=1500, name="fix"),
        """Next, what to fix, step by step. This is the to-do list. Findings that repeat are one step, with a line for
             every place, so one problem in several places is one job. Each step says what to do. For Docker images
             that run as a Compose service, the line also has the commands. KeyCensus doesn't run them; you do. Work from
             the top, then scan again.""",
        "What to fix",
    )
)

S.append(
    seg(
        r("h2:At a glance", "h2:Post-quantum readiness", name="glance"),
        """At a glance gives the counts: distinct assets, findings by severity, quantum-vulnerable keys and
             certificates, and how many sources completed. The severity tiles count what is yours to fix, like
             the summary above. Findings that belong to someone else, such as the operating system vendor, are
             shown under the tile as plus some number for others to fix, and they link to their own list.""",
    )
)

S.append(
    seg(
        r("h2:Post-quantum readiness", "h3:Migration order", name="pq"),
        """Post-quantum readiness starts with a bar: quantum-vulnerable, classically weak, reduced,
             quantum-safe and unknown, for the keys and certificates in the inventory. Below it, the key
             exchange of every endpoint. Then the dates to plan for: what must have moved by each deadline,
             how many keys, certificates and endpoints that is, how many will still be valid on the date, and
             the basis for each date and who it binds. Episode nine is all about this part.""",
        "Post-quantum",
    )
)

S.append(
    seg(
        r("h3:Migration order", "h2:PCI DSS scope", name="migration"),
        """Migration order ranks applications by Mosca's inequality: how long the data must stay
             confidential plus how long the move takes, against the years until a quantum computer that
             matters. Each row says why it ranks where it does, and which values were assumed because nobody
             declared them. Declare them under the application's risk block and the ranking gets sharper.""",
    )
)

S.append(
    seg(
        s.report(F, "h2:PCI DSS scope", end="h2:Findings", name="pci", width=1300),
        """The PCI DSS scope section answers two requirements directly. 4.2.1.1 asks for an inventory of the
             trusted keys and certificates that protect card data in transit; 12.3.3, for the protocols, cipher
             suites and algorithms in use. Only assets tagged as in scope are listed, and the box at the top says
             how complete the tagging is: here, an endpoint is not tagged in or out yet, so the scope is not
             complete.
             Episode ten covers how to tag.""",
        "PCI DSS scope",
    )
)

S.append(
    seg(
        r("h2:Findings", None, height=1500, name="findings"),
        """Findings are ranked by severity. Each one says what is wrong, why it matters, what to do, and
             which controls it maps to: PCI DSS requirements, NIST publications, the post-quantum executive
             order. The asset column carries a short stable identifier, so the same finding keeps the same
             identity from scan to scan, in tickets and in diffs.""",
        "Findings",
    )
)

S.append(
    seg(
        r("#theirs", None, height=760, name="theirs", offset=-30),
        """Below your findings, a folded list holds the ones for someone else to fix: certificates in an
             operating system trust store, CA bundles shipped inside products, public CAs' own certificates,
             provider-managed keys, and here, libraries the operating system installed. Each one says whose fix
             it is and why. You cannot change them yourself; an update or the provider does. Keeping them apart
             stops them burying what you can act on.""",
    )
)

S.append(
    seg(
        r("h2:Compliance controls", "h2:Assets", name="controls", height=900),
        """Compliance controls touched counts findings per control. It is the page an assessor asks for:
             which requirements have open findings, and how many. Every control has its framework and a one-line
             reminder of what it requires.""",
        "Controls",
    )
)

S.append(
    seg(
        r("h2:Assets", None, height=1500, name="assets"),
        """The asset table is the inventory itself: every key, certificate, protocol endpoint, algorithm and
             library. The search box filters by name, algorithm, source or state, as you saw in the earlier
             episodes. Flags show software, exportable and rotation, and used-by shows the applications.""",
        "Assets",
    )
)

S.append(
    seg(
        r("h2:Relationships", "h2:Applications", name="relationships"),
        """Relationships connect assets: which key a certificate certifies, which CA issued a certificate,
             matched by key identifier, and which Key Vault key backs a certificate. They are what lets the Chrome
             check walk a certificate's chain, which episode eight covers.""",
    )
)

S.append(
    seg(
        s.report(SAMPLE, "h2:Observed use", end="h2:Applications", name="observed", width=1100),
        """Observed use appears when you give KeyCensus key store audit logs: CloudTrail, the Vault audit
             device, Key Vault logs or Google Cloud audit logs. It lists who actually called each key, how often,
             and when last. A caller the key store does not list as a consumer is marked not in used-by, which is
             worth a look. Consumers that are allowed but never called the key are candidates for removing a
             grant. A key no log covers is shown as unknown, never as unused. This view comes from a
             different sample estate, because the demo has no audit logs.""",
        "Who uses what",
    )
)

S.append(
    seg(
        r("h2:Applications", "h2:Owners from the CMDB", name="apps"),
        """Applications lists each application with its owner, its SBOM, how many assets it uses and its
             worst finding. The worst finding on any key an application uses is that application's exposure. The
             line below counts assets no application claims.""",
    )
)

S.append(
    seg(
        r("h2:Owners from the CMDB", None, height=1300, name="cmdb"),
        """Owners from the CMDB shows how the ServiceNow export matched. Here two rows both list the host
             voltage, so its endpoint and certificate are ambiguous, and KeyCensus lists both candidates with the
             reason each matched rather than guessing. A person settles it with one line under applications.
             Below that, the assets nothing matched.""",
    )
)

S.append(
    seg(
        r(
            "h2:Link an asset",
            "h2:Sources",
            height=1100,
            name="linkhelper",
            js="document.getElementById('lk-app').value='archive-service';"
            "document.getElementById('lk-owner').value='records-team';"
            "document.querySelectorAll('input[name=lk-asset]')[11].checked=true;linkEntry()",
        ),
        """The link helper is for those unclaimed assets. Pick an asset, type its application and owner, and
             copy the applications entry it writes into your config; the next scan links it. The page only writes text; it changes
             nothing.""",
    )
)

S.append(
    seg(
        r("h2:Sources", "h2:Ignored lines", name="sources"),
        """Sources closes the report with what was reached: each source's type, asset count, status and
             coverage, such as mounts expected and scanned, and how long it took. If anything here is not
             complete, the summary at the top already said so.""",
        "Sources",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "Read top down: <b>summary</b>, then <b>what to fix</b>, then the rest",
                "Severity counts are <b>yours</b>; others' fixes are listed apart",
                "A report that is <b>not complete</b> says so in its first box",
                "Next: where findings come from, and how to change them with a policy pack",
            ],
            name="summary-end",
        ),
        """To remember: read it top down, the summary first, then what to fix, then the rest. Severity
    counts are what you can fix; other people's fixes are listed apart. And a report that is not complete
    says so in its first box. Next episode: where findings come from, and how to change them with your own
    policy pack.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "reading-the-report",
        "title": "KeyCensus training 7: Reading the report",
        "description": (
            "A section-by-section tour of the KeyCensus HTML report: executive summary, what to fix step by step, counts, post-quantum "
            "readiness and migration order, PCI DSS scope, findings and whose fix each is, controls, "
            "assets, relationships, observed use, applications, CMDB owners, the link helper and coverage."
        ),
    },
    S,
)
