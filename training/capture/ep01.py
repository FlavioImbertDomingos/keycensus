"""Episode 1: what KeyCensus is, and a first scan of the demo estate."""

from common import (
    DEMO_CONFIG,
    EPISODES,
    REPO,
    REPORT,
    Screens,
    find,
    lines_with,
    prompt,
    seg,
    term_lines,
    work,
    write_episode,
)

EP = "01"
s = Screens(EPISODES / EP / "screens", EP, "Episode 1 · First scan")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 1",
            "What KeyCensus is, and your first scan",
            "A census of every cryptographic key, certificate and protocol you own.",
        ),
        """Welcome to the KeyCensus training series. In this first episode you will see what KeyCensus is
             for, run it against a demo estate, and read what it tells you. Every later episode goes deeper into
             one part of what you see here.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.points(
            "The problem it solves",
            [
                "Keys and certificates live in <b>HSMs, cloud KMS, Vault, files, code, load balancers and Kubernetes</b>",
                "Few organizations can say how many they have, where they are, or <b>which application breaks</b> if one is revoked",
                "<b>PCI DSS 4.0.1, requirement 12.3.3:</b> an inventory of cipher suites and protocols in use, reviewed every year",
                "<b>NIST:</b> no new use of P-256 and Ed25519 after 2027, or of RSA and larger curves after 2032",
            ],
            name="problem",
        ),
        """Here is the problem. Keys and certificates are spread across hardware security modules, cloud key
    services, Vault, files on servers, source code, load balancers and Kubernetes. Most organizations cannot
    say how many they have, where they are, or which application breaks if one of them is revoked. Two
    deadlines make that urgent. PCI DSS 4.0.1 requirement 12.3.3 asks for an inventory of the cipher suites and
    protocols in use, reviewed at least once a year, and it has been in force since March 2025. And NIST
    disallows new use of small elliptic curves such as P-256 after 2027, and of RSA and larger curves after
    2032, because a large quantum computer could break it. You cannot plan a migration for keys you have not
    counted.""",
        "The problem",
    )
)

S.append(
    seg(
        s.flow(
            "How it works",
            [
                (
                    "Sources",
                    "HSMs, key managers, cloud KMS, PKI, load balancers, Kubernetes, files, code, hosts, TLS, SSH and "
                    "VPN endpoints",
                    "#0a5cff",
                ),
                (
                    "Inventory",
                    "One record per key, certificate, protocol and library, with where it was found and how much "
                    "of each source was reached",
                    "#00a05a",
                ),
                (
                    "Analysis",
                    "Policy packs, post-quantum dates, the P-256 CA changes, who uses each key, PCI DSS scope",
                    "#ffb400",
                ),
                (
                    "Outputs",
                    "HTML report, CycloneDX CBOM, CSV, SARIF, metrics, tickets, and AI agent access",
                    "#e6261f",
                ),
            ],
            name="flow",
        ),
        """KeyCensus works in four steps. It reads from sources, from HSMs and cloud key services to files, code
    and network endpoints. It turns everything it finds into one inventory, with a record per key,
    certificate, protocol or library, and it keeps track of how much of each source it actually reached. It
    analyses that inventory against a versioned policy pack, the post-quantum dates, and who uses each key.
    Then it writes the outputs people use: an HTML report, a CycloneDX cryptographic bill of materials, a
    spreadsheet export, and more.""",
        "How it works",
    )
)

S.append(
    seg(
        s.web(
            (REPO / "docs/3d/index.html").as_uri() + "#capture",
            name="map3d",
            wait="window.__kc && window.__kc.ready",
            width=900,
            js="window.__kc.capture(12, 90)",
        ),
        """This is the same picture as a 3D map, which ships with the documentation. Sources sit on the
             ground floor, the inventory above them, then evidence and analysis, and the outputs at the top. You
             can open it from the README, turn it, and click any stop to see what it does.""",
    )
)

S.append(
    seg(
        s.points(
            "Built to be safe to run",
            [
                "<b>Read-only</b> toward every key store. It lists and reads metadata; it never uses, exports or changes a key",
                "<b>Least privilege per source:</b> ready-made roles and policies in <code>deploy/</code>",
                "<b>Secrets stay out of the config file:</b> environment variables, files or your secret store",
                "<b>The one write</b> is tickets in Jira or ServiceNow, and only with <code>--apply</code>",
            ],
            name="safe",
        ),
        """A tool that touches every key store has to be safe to run. KeyCensus is read-only toward all of them:
    it lists keys and reads their metadata, and it never uses, exports or changes a key. Each source has a
    least-privilege grant ready to deploy, in the deploy folder of the repository. Credentials stay out of the
    config file: each one can come from an environment variable, a file, or a secret store such as Vault or
    AWS Secrets Manager, and an inline value is only a last resort. The only thing KeyCensus can write is a
    ticket in Jira or ServiceNow, and only when you ask for it with the apply flag.""",
    )
)

S.append(
    seg(
        s.terminal(
            [
                prompt("brew install flavioimbertdomingos/keycensus/keycensus"),
                '<span class="dim"># or, with Python 3.11 or later:</span>',
                prompt('pipx install "keycensus[all]"'),
                "",
                '<span class="dim"># or the container image, or the Helm chart</span>',
            ],
            name="install",
        ),
        """To install it on a Mac or on Linux, use the Homebrew tap, or pipx with Python 3.11 or later.
             The extras in brackets pull in the client libraries for each kind of source; all takes every one,
             or you can name only the ones you need, such as vault or aws. There are also single-file binaries
             on the releases page, a container image, and a Helm chart for Kubernetes. Episode two covers
             configuration and the guided setup.""",
        "Install",
    )
)

S.append(
    seg(
        s.terminal(
            [
                prompt("git clone https://github.com/FlavioImbertDomingos/keycensus.git"),
                prompt("cd keycensus"),
                prompt("docker compose up -d"),
                "",
                '<span class="dim"># about a minute later:</span>',
                '<span class="dim">#   report   http://localhost:9742/report.html</span>',
                '<span class="dim">#   CBOM     http://localhost:9742/cbom.json</span>',
                '<span class="dim">#   metrics  http://localhost:9742/metrics</span>',
            ],
            name="demo-up",
        ),
        """The fastest way to see it working is the demo. Clone the repository and run docker compose up.
             You need nothing else: no HSM, no cloud account and no licence. After about a minute, the report is
             at localhost port 9742.""",
        "The demo estate",
    )
)

S.append(
    seg(
        s.points(
            "What the demo starts",
            [
                "<b>softhsm</b> · a real PKCS#11 token with planted keys: 3DES, RSA-1024, an extractable key-encryption key",
                "<b>vault</b> · a real HashiCorp Vault with Transit keys and a PKI mount",
                "<b>fake-aws</b> · moto, an AWS emulator the real AWS client cannot tell apart",
                "<b>voltage</b> · a mock Voltage SecureData export, with keys long overdue for rotation",
                "<b>app-certs</b> · a folder of flawed files: expired, expiring, RSA-1024, an orphan private key",
                "<b>edges</b> · an HTTPS port, scanned like any TLS endpoint",
            ],
            name="demo-sources",
        ),
        """The demo uses real code paths with stand-in backends. A real PKCS#11 token, using SoftHSM, seeded
    with keys. A real Vault dev server with Transit keys and a PKI mount. An AWS emulator called moto, which
    the real AWS client library cannot tell apart from AWS. A mock Voltage export. A folder of deliberately
    flawed certificate files. And one HTTPS endpoint. Each one is planted with problems, so every kind of
    finding shows up.""",
    )
)

cfg, first = lines_with(DEMO_CONFIG, "policy:", "- name: edges")
cfg_rows = cfg.split("\n")
pin = first + next(i for i, r in enumerate(cfg_rows) if "pin_env" in r)
S.append(
    seg(
        s.file(
            "/config/keycensus.yml",
            cfg,
            name="config",
            first=first,
            font=24,
            highlight=[pin - 4, pin - 3, pin],
            src="config/keycensus.demo.yml",
        ),
        """This is the demo's configuration file. It names a policy pack, and then lists the sources. Each
             source has a name you choose, which shows on every asset it finds, a type, and options for that
             type. Look at the PIN for the HSM: the file holds only the name of an environment variable,
             pin underscore env, never the PIN itself. That pattern is the same for every credential.""",
    )
)

scan = work("demo-scan.txt")
head, _, rest = scan.partition("\n\nassets:")
cmd = "docker compose exec keycensus keycensus scan -c /config/keycensus.yml -o /out"
S.append(
    seg(
        s.terminal(term_lines(cmd, head), name="scan-run", font=20),
        """Now run a scan by hand. Inside the demo container, keycensus scan takes the config file and an
             output folder. Each source runs on its own, so a broken one is reported and the rest still
             finish. Then the applications declared in the config are linked to the keys they use, and the
             output files are written.""",
        "Running a scan",
    )
)

lines = term_lines(None, "assets:" + rest)
pol = find(lines, "policy:")
brief = next(i for i in range(pol, len(lines)) if lines[i] == "") + 1
quantum = find(lines, "quantum:")
head_rows = list(range(0, find(lines, "sources:") + 1))
sev_rows = list(range(find(lines, "findings:"), brief - 1))
S.append(
    seg(
        s.terminal(lines[: brief - 1], name="scan-summary", highlight=head_rows, font=26),
        """The summary starts with counts: assets by kind, how many are linked to the applications declared
             in the config, how many no application claims yet, and the sources. Here every source completed in
             full. That line matters more than it looks: if a source were only partly reached, because a
             permission was missing for example, it would say partial here, and the report would say what was
             missed.""",
    )
)

S.append(
    seg(
        s.terminal(lines[: brief - 1], name="scan-findings", highlight=sev_rows, font=26),
        """Next, the findings by severity. The policy line names the pack and its version, so every result
             says which rules produced it. The PCI line counts the assets tagged as being in PCI DSS scope, and
             warns about any endpoint not yet tagged in or out.""",
    )
)

S.append(
    seg(
        s.terminal(lines[brief:quantum], name="scan-brief", font=26),
        """Then comes a plain-language brief for people who do not read finding lists. The problems to fix
             now, with the most serious named first. Plan ahead explains the post-quantum position in one
             paragraph, starting with the keys that encrypt data, because data copied today could be decrypted
             later. Already done, and checked, close the brief.""",
    )
)

end = min(len(lines), quantum + 17)
S.append(
    seg(
        s.terminal(
            lines[quantum:end] + (['  <span class="dim">…</span>'] if end < len(lines) else []),
            name="scan-quantum",
            font=26,
        ),
        """The quantum block counts what has to move by each date: what already fails today's rules, the
             small curves that NIST disallows after 2027, what must move to post-quantum key establishment by the
             end of 2030 and to post-quantum signatures by the end of 2031, and everything by 2032. Below it, the worst findings come first, each with the asset and a
             one-line title. The rest are in the report.""",
    )
)

S.append(
    seg(
        s.points(
            "What a scan writes",
            [
                "<code>report.html</code> · the report for people: problems first, then the whole inventory",
                "<code>inventory.json</code> · the source of truth; every other output is rendered from it",
                "<code>cbom.json</code> · a CycloneDX cryptographic bill of materials for other tools",
                "<code>inventory.csv</code> · one row per asset, for a spreadsheet",
            ],
            name="outputs",
        ),
        """These files come out of every scan. The HTML report is for people. The inventory JSON file is the
    source of truth: every other output can be rendered from it again without rescanning. The CBOM is a
    CycloneDX cryptographic bill of materials that other tools, such as Dependency-Track, can read. And the
    CSV file has one row per asset for anyone who prefers a spreadsheet. Episode eleven covers the other
    outputs you can turn on.""",
    )
)

S.append(
    seg(
        s.report(REPORT, "h2:Executive summary", height=1200, name="report-top"),
        """Here is the top of the report. The executive summary repeats the brief. Under it is what to
             fix, step by step, in order. The counts and the full lists come after that. Episode seven walks through every section of this page, one at a
             time.""",
        "The report",
    )
)

eps = [
    "1 · What it is and a first scan",
    "2 · Configuration, init and doctor",
    "3 · HSMs and key managers",
    "4 · Cloud key services",
    "5 · Certificates, network and platforms",
    "6 · Code, libraries and host stores",
    "7 · Reading the report",
    "8 · Findings and policy packs",
    "9 · Post-quantum planning",
    "10 · Triage, tickets, PCI scope and owners",
    "11 · Outputs, automation and AI agents",
]
S.append(
    seg(
        s.grid("The series", eps, on=[0], name="series"),
        """That is the whole loop: configure sources, scan, and read the result. The rest of the series
             takes each part in turn: configuration, then the sources in three episodes, the report, findings
             and policy, post-quantum planning, acting on the results, and finally the outputs, automation and
             AI agent access. In the next episode, we write a configuration from scratch.""",
        "What is next",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "what-keycensus-is-and-a-first-scan",
        "title": "KeyCensus training 1: What KeyCensus is, and your first scan",
        "description": (
            "What KeyCensus does, why a cryptographic inventory matters now (PCI DSS 4.0.1 requirement "
            "12.3.3 and the NIST IR 8547 post-quantum dates), how to install it, and a first scan of the "
            "demo estate, read line by line."
        ),
        "links": ["Try the demo: https://github.com/FlavioImbertDomingos/keycensus#try-the-demo"],
    },
    S,
)
