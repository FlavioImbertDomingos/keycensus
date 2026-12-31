"""Episode 9: post-quantum planning."""

from common import EPISODES, FULL, REPO, Screens, seg, term_hl, term_lines, work, write_episode

EP = "09"
s = Screens(EPISODES / EP / "screens", EP, "Episode 9 · Post-quantum planning")
S = []
PQ = REPO / "docs/PQC-TIMELINE.md"
F = FULL

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 9",
            "Post-quantum planning",
            "From the deadlines to a migration order you can defend.",
        ),
        """Most organizations know they must move to post-quantum cryptography. Few know what to move
             first. This episode goes from the dates that drive the work, to how KeyCensus classifies every key
             and endpoint, to a migration order per application with the reasons written down.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(PQ, "# Post-quantum transition timeline", upto="## The executive summary", name="timeline", font=23),
        """Start with the dates. NIST published the post-quantum standards, ML-KEM, ML-DSA and SLH-DSA, in
             August 2024. PCI DSS 12.3.3 has required a cryptographic inventory since March 2025. US Executive
             Order 14412 moves federal high-value systems to post-quantum key establishment by the end of 2030
             and signatures by the end of 2031. And in December 2026 NIST replaced its single deadline
             with one per algorithm: no new use of small curves such as P-256 and Ed25519 after 2027, and of RSA
             and larger curves after 2032. Each row says whether it
             is binding and what KeyCensus gives you for it.""",
        "The dates",
    )
)

S.append(
    seg(
        s.points(
            "How every key is classed",
            [
                "<b>quantum-vulnerable</b> · P-256 and Ed25519: until 2027; RSA, P-384 and DH: until 2032",
                "<b>hybrid</b> · X25519MLKEM768 and friends: allowed, but NIST calls them temporary",
                "<b>quantum-safe</b> · ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-2",
                "<b>classically weak</b> · 3DES, DES, RC4: replace now, quantum or not",
                "<b>reduced</b> · AES-128 and AES-192: a margin note for very long-lived data",
            ],
            name="classes",
        ),
        """Every key, certificate and endpoint gets a quantum class. Quantum-vulnerable covers RSA,
    elliptic-curve and Diffie-Hellman at any size. Hybrid is classical plus ML-KEM key exchange: allowed, but
    temporary. Quantum-safe covers the new standards and strong symmetric crypto. Classically weak is already
    broken today. And reduced is AES-128 and AES-192, a note for data that must stay secret for decades;
    NIST does not ask you to move off them, so you can switch that rule off.""",
        "Classes",
    )
)

S.append(
    seg(
        s.report(F, "h2:Post-quantum readiness", end="h3:Migration order", name="report-pq", width=1100),
        """In the report, the readiness bar shows the share of each class. Below it, the dates table counts
             what has to move by each deadline. Keys and endpoints on small curves come first, in 2027. A key that encrypts falls due in 2030, at the key establishment
             date, because data copied today can be read later. A signing key falls due in 2031. Everything
             quantum-vulnerable is disallowed after 2032. Still valid on the date counts keys and certificates
             that will still be in service when the deadline passes, so normal renewal will be too late for
             them.""",
        "In the report",
    )
)

S.append(
    seg(
        s.doc(PQ, "## The executive summary", upto="## What changed", name="rows"),
        """The documentation spells out exactly what each row counts. Two choices worth knowing. CA
             certificates are counted apart from the headline percentage, because most belong to a public CA:
             replace the ones you run, and the rest move when your CA does. And a key that both signs and
             decrypts falls due at the earlier date. The same numbers are exported as Prometheus metrics, so you
             can alert when anything still waits on the 2030 date with a year to go.""",
    )
)

S.append(
    seg(
        s.doc(PQ, "## Hybrid key exchange", upto="## Migration order", name="hybrid"),
        """For endpoints, the question is key exchange. TLS 1.3 groups and SSH key exchange are read
             directly. A hybrid such as X25519MLKEM768 meets the 2027 and 2030 dates and gets an informational finding, so
             the second move, to ML-KEM alone, stays on the plan. A classical exchange is medium, because
             recorded traffic is the harvest-now, decrypt-later case.""",
        None,
    )
)

plan = work("pqc-plan.txt")
S.append(
    seg(
        s.terminal(term_lines("keycensus pqc-plan -i out/inventory.json", plan), name="plan", font=22),
        """Now the order. keycensus pqc-plan ranks applications, not keys, because applications are what
             teams migrate. Each application gets a priority, start now, next or later, and the lines under it
             are the reasons: how many keys must move by which date, how much work that is and where the keys
             live, and how much margin is left. An application that holds card data can still rank later, when
             its key-establishment keys are already post-quantum.""",
        "Migration order",
    )
)

S.append(
    seg(
        s.doc(PQ, "## Migration order", upto="```yaml", name="mosca", font=23),
        """The ranking applies Mosca's inequality to each application. X is how long its data must stay
             confidential, Y is how long the move will take, and Z is the years until a quantum computer can
             break the cryptography. If X plus Y is more than Z, data recorded today will still matter when it
             can be read: start now. Signatures cannot be forged after the fact, so signing keys only need to
             move before Z. The table shows where each input comes from when you do not declare it.""",
        None,
    )
)

S.append(
    seg(
        s.file(
            "keycensus.yml",
            """applications:
  - name: payments-api
    owner: payments-team
    pci_scope: true
    risk:
      classification: pci        # public | internal | confidential | restricted | pci
      confidential_years: 10     # X
      exposure: internet         # internet | partner | internal
      replacement: planned       # supported | planned | unsupported
      # migration_years: 2       # Y, else estimated from the effort
""",
            name="risk",
            highlight=[5, 6, 7, 8, 9],
        ),
        """Values you do not declare are assumed, and the plan names every assumption. Declare them under
             the application's risk block: data classification, years confidential, exposure, and whether a
             post-quantum replacement is supported, planned or unsupported. The CMDB's data classification also
             feeds in. A plan built on declared values is one you can defend to an assessor or a board.""",
        "Declaring risk",
    )
)

plan30 = work("pqc-plan-2030.txt")
p30 = term_lines("keycensus pqc-plan -i out/inventory.json --crqc-year 2030", "\n".join(plan30.split("\n")[:12]))
S.append(
    seg(
        s.terminal(p30, name="plan2030", highlight=term_hl(p30, "start now"), font=22),
        """Z is a planning assumption, not a prediction, so test it. With an earlier crqc-year, the margin
             shrinks, and applications whose confidentiality years plus migration years no longer fit move up to
             start now. Run the plan with a pessimistic year in your board pack, and show which applications
             change.""",
        None,
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "The <b>dates</b>: small curves by 2027, key establishment by 2030, signatures by 2031, everything by 2032",
                "Encryption and key exchange first: <b>harvest now, decrypt later</b>",
                "<code>keycensus pqc-plan</code> ranks <b>applications</b>; declare <code>risk:</code> to replace assumptions",
                "Use the <code>nist-pqc</code> pack to raise severities on the dates; next: acting on the results",
            ],
            name="summary",
        ),
        """To remember: small curves by 2027, key establishment by 2030, signatures by 2031, and nothing
    quantum-vulnerable after 2032. Encryption and key exchange come first, because of harvest now, decrypt later. pqc-plan ranks
    applications and shows its assumptions; declare risk to replace them. And the nist-pqc pack raises the
    severities as the dates arrive. Next episode: turning findings into work with triage, tickets, PCI scope
    and owners.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "post-quantum-planning",
        "title": "KeyCensus training 9: Post-quantum planning",
        "description": (
            "The post-quantum deadlines (NIST IR 8547, EO 14412, PCI DSS 12.3.3), how KeyCensus classifies "
            "every key and endpoint, the dates table in the report, hybrid key exchange, and a migration "
            "order per application with keycensus pqc-plan and Mosca's inequality."
        ),
        "links": ["Timeline: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/PQC-TIMELINE.md"],
    },
    S,
)
