"""Episode 8: findings and policy packs."""

from common import EPISODES, FULL, REPO, Screens, seg, term_hl, term_lines, work, write_episode

EP = "08"
s = Screens(EPISODES / EP / "screens", EP, "Episode 8 · Findings and policy packs")
S = []
POL = REPO / "docs/POLICY.md"
F = FULL
POLICY_DIR = "training/estate/policy"

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 8",
            "Findings and policy packs",
            "Where findings come from, why each has its severity, and how to set your own rules.",
        ),
        """Every finding in KeyCensus comes from a rule in a policy pack. In this episode you will see what a
             finding contains, the rules and their severities, how to write your own pack, how to check and
             compare packs before rolling them out, and how to use a pack as a gate in CI.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.report(F, "h2:Findings", height=640, name="finding", width=1100),
        """Take the first finding. It has a severity, a title, the asset and its source, and a detail line
             that says exactly what was seen: here, how long ago the certificate expired. Under what to do is the
             remediation. On the right are the controls it maps to. Behind the scenes it also records the rule,
             the pack and version that produced it, and whose fix it is.""",
        "A finding",
    )
)

rules = work("rules.txt")
S.append(
    seg(
        s.terminal(term_lines("keycensus rules", rules), name="rules", font=24, cmd="keycensus rules"),
        """keycensus rules lists every rule in a pack with its severity and whether it is on. There are
             rules for weak algorithms and key sizes, rotation and cryptoperiods, certificate expiry and
             validity, key protection, TLS and SSH, the quantum rules, private key files, code, payment HSMs,
             crypto libraries, the P-256 CA changes in Windows and the browsers, and CNSA 2.0. Most are on by default;
             a few, such as ignore without reason, are off until you turn them on.""",
        "The rules",
    )
)

S.append(
    seg(
        s.doc(POL, "### Why these severities", name="why"),
        """The severities follow one idea: how soon you must act. Critical means something is failing now,
             such as an expired certificate. High means a control is failed outright, such as a broken algorithm
             or a weak key; an assessor will write it up. Medium means a control is at risk or there is a real
             security gap, such as overdue rotation or an exportable key. Low is hygiene, to fix in the next
             change window. And info is the inventory facts an assessor wants to see you know.""",
    )
)

S.append(
    seg(
        s.doc(POL, "### The quantum rules", name="quantum-rules"),
        """The quantum rules deserve a word. A quantum-vulnerable key that encrypts or wraps other keys is
             medium, because data recorded today can be decrypted later: harvest now, decrypt later. A
             signing-only key is low, because a forged signature only matters once a quantum computer exists, unless
             it is on a small curve such as P-256: NIST disallows those after 2027, so they are medium.
             Classical key exchange on an endpoint is medium, and a hybrid exchange is informational: allowed,
             but temporary.""",
    )
)

S.append(
    seg(
        s.file(
            "acme-crypto.yml",
            (REPO / POLICY_DIR / "acme-crypto.yml").read_text(),
            name="pack",
            src=f"{POLICY_DIR}/acme-crypto.yml",
        ),
        """Now your own pack. A pack lists only what it changes, and extends the default. It has a name, a
             version you bump on every change, the date it takes effect, a review date, and an owner. Here we set
             shorter cryptoperiods, which the default puts at 365 days for symmetric keys and 730 for asymmetric,
             make overdue rotation high with the reason written down, add a schedule that raises
             quantum-vulnerable encryption to high from 2028, and treat software keys as medium.""",
        "Your own pack",
    )
)

S.append(
    seg(
        s.doc(POL, "## Packs", upto="### What a scan records", name="settings", drop=[]),
        """Each rule can be switched off, re-graded, given a start date, stepped up on a schedule, limited
             to some sources or kinds, mapped to your own control IDs and references, and given a rationale for
             reviewers. Cryptoperiods and certificate thresholds are replaced wholesale when present: your
             numbers are the numbers. That policy file is also the documented cryptoperiod PCI DSS 3.7.4 asks
             for.""",
    )
)

val = work("policy-validate.txt").split("\n")
vl = (
    term_lines("keycensus policy validate acme-crypto.yml", val[0])
    + [""]
    + term_lines("keycensus policy validate typo.yml", "\n".join(val[1:]))
)
S.append(
    seg(
        s.terminal(vl, name="validate", highlight=term_hl(vl, "Error")),
        """Before rolling a pack out, validate it. A pack with an unknown rule, setting, severity or date is
             refused, with the closest rule name suggested. That matters: a typo in a rule name used to switch
             nothing off, and nobody would notice.""",
        "Check, compare, preview",
        deps=[
            {"kind": "cmd", "cmd": "keycensus policy validate acme-crypto.yml", "cwd": POLICY_DIR},
            {"kind": "cmd", "cmd": "keycensus policy validate typo.yml", "cwd": POLICY_DIR},
        ],
    )
)

S.append(
    seg(
        s.terminal(
            term_lines("keycensus policy diff default acme-crypto.yml", work("policy-diff.txt")),
            name="diff",
            font=23,
            cmd="keycensus policy diff default acme-crypto.yml",
            cwd=POLICY_DIR,
        ),
        """policy diff shows what a new pack changes compared with another, setting by setting. Put that in
             the change request, so reviewers see exactly which thresholds and severities move.""",
    )
)

show = work("policy-show.txt")
sl = term_lines("keycensus policy show acme-crypto.yml --as-of 2028-02-01", "\n".join(show.split("\n")[:12]))
S.append(
    seg(
        s.terminal(
            sl,
            name="asof",
            highlight=term_hl(sl, "review"),
            cmd="keycensus policy show acme-crypto.yml --as-of 2028-02-01",
            cwd=POLICY_DIR,
        ),
        """policy show prints a pack: its version, dates, references and every rule. With as-of, it shows
             what the pack does on any date, so you can preview a schedule. Shown a date after its review date,
             the pack says it is overdue for review.""",
    )
)

S.append(
    seg(
        s.doc(POL, "### What a scan records", upto="### Built-in packs", name="records"),
        """Every scan records the pack it used: name, version, a digest of the merged pack, its dates, and
             the date the rules were evaluated on. Every finding records the pack and version too. The digest
             changes with any edit, so a pack edited without a version bump still shows up as a policy change in
             a diff.""",
        None,
    )
)

S.append(
    seg(
        s.doc(POL, "### Built-in packs", upto="## Cryptoperiods", name="builtin"),
        """Three packs are built in. Default is a conservative reading of PCI DSS 4.0.1 and the NIST
             publications, with severities that do not change with the date. nist-pqc is the default plus
             NIST's dates of December 2026: encryption and key exchange on small curves are high now and critical
             from 2028, and on RSA and larger curves high from 2029 and critical from 2033. cnsa is the default plus the NSA's CNSA 2.0 suite, for national security systems
             and their suppliers, with a deadline for each kind of system.""",
    )
)

S.append(
    seg(
        s.doc(REPO / "docs/CHROME-P256.md", "# ", name="chrome", upto="## What gets a finding"),
        """One rule is about a set of dated changes. Windows stops trusting P-256 root certificates on the
             twenty-third of February 2027, and Chrome, Edge, Firefox and Apple stop trusting CA keys on the
             P-256 curve on the fifteenth of March. KeyCensus carries the list of affected CA keys and which
             root programs trust each, walks each certificate's chain, and raises chrome-p256-ca with the
             clients that will reject it and when: high now, critical from the first of those dates.""",
        "The P-256 CA change",
    )
)

S.append(
    seg(
        s.doc(POL, "## Who can fix it", name="fixowner"),
        """Each finding also says whose fix it is: yours, a public CA's, the operating system vendor's, or a
             product vendor's, with the reason. The test is narrow on purpose: anything it does not recognise is
             yours. Certificates you add to a trust store yourself stay yours, and so do CA certificates an
             administrator or Group Policy added to a system store, unless a public CA runs them.""",
        "Whose fix",
    )
)

ci = work("ci.txt")
ci_lines = [l for l in ci.split("\n") if l.startswith(("findings:", "policy:", "failing:"))]
code = next((l.split("=")[1] for l in ci.split("\n") if l.startswith("exit=")), "1")
cl = term_lines("keycensus scan -c keycensus.yml -o out --fail-on critical", "...\n" + "\n".join(ci_lines))
S.append(
    seg(
        s.terminal(cl + [term_lines("echo $?", code)[0], code], name="ci", highlight=term_hl(cl, "failing")),
        """Finally, a pack is also a gate. scan with fail-on critical exits with code 1 when any finding is
             at least that severe, so a pipeline can stop. Episode eleven covers the other exit codes, for new
             findings and for incomplete scans.""",
        "A CI gate",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "Every finding names its <b>rule</b>, <b>pack</b> and <b>version</b>",
                "Your pack lists only what it changes: <b>validate</b>, <b>diff</b> and <b>show --as-of</b> before rollout",
                "Write the <b>rationale</b>: the pack is your documented policy",
                "Next: post-quantum planning, from the dates to the migration order",
            ],
            name="summary",
        ),
        """To remember: every finding names its rule, pack and version. Your own pack lists only what it
    changes; validate it, diff it and preview it before rollout, and write down why each setting is what it
    is, because the pack is your documented policy. Next episode: post-quantum planning.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "findings-and-policy-packs",
        "title": "KeyCensus training 8: Findings and policy packs",
        "description": (
            "What a KeyCensus finding contains, every rule and its severity, writing your own versioned "
            "policy pack with cryptoperiods, dates and schedules, validating and comparing packs, the P-256 "
            "CA changes in Windows and the browsers, whose fix each finding is, and failing a CI job on findings."
        ),
        "links": ["Policy: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md"],
    },
    S,
)
