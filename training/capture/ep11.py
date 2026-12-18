"""Episode 11: outputs, automation and AI agents."""

import json

from common import EPISODES, REPO, WORK, Screens, seg, term_hl, term_lines, work, write_episode

EP = "11"
s = Screens(EPISODES / EP / "screens", EP, "Episode 11 · Outputs, automation, AI agents")
S = []
D = REPO / "docs"
SG = WORK / "signed"

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 11",
            "Outputs, automation and AI agents",
            "CBOM, SARIF, Dependency-Track, metrics, signed evidence, CI gates, Kubernetes, and read-only "
            "access for AI agents.",
        ),
        """In the last episode of the series we look at everything that leaves KeyCensus: the file formats,
             the metrics, signed evidence for auditors, running it in CI and Kubernetes, and how an AI agent can
             answer questions from the inventory without being able to change anything.""",
        "Welcome",
    )
)

cbom = json.loads((SG / "out/cbom.json").read_text())
comp = next(
    c for c in cbom["components"] if c.get("name", "").startswith("RSA") or c.get("type") == "cryptographic-asset"
)
key = next(c for c in cbom["components"] if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material")
S.append(
    seg(
        s.file("out/cbom.json (one key)", json.dumps(key, indent=2)[:2600], name="cbom", font=21),
        """The CBOM is a CycloneDX 1.6 cryptographic bill of materials, or 1.7 if you ask. Each key,
             certificate, protocol and algorithm is a component with its crypto properties: here a key's type,
             size, state, dates, whether it is in hardware, and a reference to its algorithm component. KeyCensus
             properties carry what CycloneDX has no field for, such as the source and the quantum class. Findings
             become vulnerabilities with their controls. Dependency-Track and other CycloneDX tools read it as it
             is.""",
        "File formats",
    )
)

S.append(
    seg(
        s.doc(D / "SARIF.md", "# SARIF output", upto="## Locations", name="sarif"),
        """SARIF is the format code scanning tools use. Ask for it with the format flag and upload it to
             GitHub code scanning: code findings, such as a committed key or an ECB call, show on the pull
             request at the file and line.""",
        None,
    )
)

S.append(
    seg(
        s.doc(D / "DEPENDENCY-TRACK.md", "# Dependency-Track", upto="## Options", name="dtrack"),
        """keycensus upload dtrack sends the CBOM to OWASP Dependency-Track, where it sits next to each
             application's SBOM. Dependency-Track keeps the history, so you can see an application's
             cryptography change version by version.""",
        None,
    )
)

met = work("metrics.txt")
S.append(
    seg(
        s.terminal(term_lines("curl -s localhost:9742/metrics | grep keycensus_", met), name="metrics", font=21),
        """keycensus serve rescans on an interval and serves Prometheus metrics: findings by rule, severity
             and source, the quantum-vulnerable ratio, days left to each post-quantum date, scan duration and
             failures, and changes by urgency. A Grafana dashboard ships in the repository. The report, the CBOM
             and the inventory are served too, but only with a token, or through your identity provider with
             OIDC; metrics stay public by default.""",
        "Metrics and serve",
    )
)

kg = work("signed/keygen.txt")
S.append(
    seg(
        s.terminal(
            term_lines("keycensus keygen", kg)
            + [""]
            + term_lines(
                "keycensus scan -c keycensus.yml -o out",
                "...\nwrote out/manifest.json, manifest.json.sig, manifest.json.mldsa.sig",
            ),
            name="keygen",
        ),
        """For evidence, sign the scan. keycensus keygen creates a signing key pair with two algorithms in
             it: Ed25519, and ML-DSA-65, the post-quantum signature standard. Point signing at the private key and
             every scan writes a manifest with the hash of each output, signed with both. Add a timestamp
             authority and the manifest also gets an RFC 3161 timestamp, which proves when the scan ran.""",
        "Signed evidence",
    )
)

ver = work("signed/verify.txt")
bad = work("signed/verify-bad.txt")
vl = term_lines("keycensus verify out --public-key keycensus-signing.pub.pem --require-ml-dsa", ver)
bl = term_lines("keycensus verify out --public-key keycensus-signing.pub.pem", bad)
both = vl + [""] + bl
S.append(
    seg(
        s.terminal(
            both, name="verify", font=20, highlight=[len(vl) + 1 + i for i in term_hl(bl, "MODIFIED", "FAILED")]
        ),
        """Whoever receives the folder runs keycensus verify with the public key. It checks both signatures,
             then every file's hash. Change one byte of the report and verification fails, naming the file. Hand
             an assessor the folder and the public key, and the results are evidence, not screenshots. An audit
             block adds a hash-chained log of every scan, report read and webhook, which keycensus audit verify
             checks.""",
    )
)

S.append(
    seg(
        s.doc(D / "OFFLINE.md", "# Offline", upto="## The proof", name="offline"),
        """For an air-gapped segment, scan with offline. Only sources that read local files are allowed, and
             every network connection and DNS lookup is refused while the scan runs, so the result can show it
             made none. With redact paths, file paths are replaced by stable hashes, so the result is safe to
             carry out on removable media.""",
        None,
    )
)

ci_md = REPO / "README.md"
S.append(
    seg(
        s.doc(
            ci_md, "## CI/CD", upto="## Security model", name="ci", url="github.com/FlavioImbertDomingos/keycensus#cicd"
        ),
        """In CI, the exit codes are the interface. Fail on any finding at a severity, on new findings only,
             on a change that would page, or on a scan that was not complete. Keep the SARIF for code scanning,
             the CBOM for Dependency-Track, and triage plans or tickets as part of the same job.""",
        "CI and Kubernetes",
    )
)

S.append(
    seg(
        s.doc(D / "HELM.md", "# Helm", upto="## Alerting on change", name="helm"),
        """In Kubernetes, the Helm chart runs keycensus serve as a deployment, with the config from a
             ConfigMap, credentials from a Secret, a ServiceMonitor for Prometheus, and optional read-only RBAC if
             you want the cluster itself scanned.""",
        None,
    )
)

S.append(
    seg(
        s.image(REPO / "docs/img/ai-agent-mcp.png", name="mcp-image"),
        """Last, AI agents. keycensus mcp serves the inventory to any assistant or agent that speaks the
             Model Context Protocol. Here an agent asks what must move before the 2030 post-quantum date, calls
             the pqc plan tool, and answers from the inventory itself, not from a pasted report.""",
        "AI agents",
    )
)

S.append(
    seg(
        s.doc(D / "MCP.md", "## The tools", upto="## Security design", name="mcp-tools"),
        """The tools cover a summary, search, one asset in full, findings, a rule's explanation, coverage,
             the post-quantum plan, changes since the last scan, and triage. Each is read-only, and results are
             capped so one question cannot flood the model. One more tool, propose action, appears only when
             you start the server with allow proposals; the next screens cover it.""",
    )
)

S.append(
    seg(
        s.doc(D / "MCP.md", "## Security design", upto="## Proposing a fix", name="mcp-security"),
        """The security design is the point. No tool scans, connects to a key store or writes a file; the
             server reads one JSON file. The inventory holds no key material. Text from scanned systems, such as
             a certificate subject or a key label, is treated as untrusted, because whoever controls that system
             wrote it. Such text can at worst mislead an answer, or queue a request that a person declines.
             Paths can be redacted before anything reaches the model, and every question can be logged in a
             hash-chained audit log. Findings still come from the policy engine, the same way every time, so
             they stay evidence.""",
    )
)

S.append(
    seg(
        s.doc(D / "ACTIONS.md", "# Actions after approval", upto="## The actions", name="actions-steps"),
        """A few findings have a fix that is one safe call: turning on rotation of a KMS key, or asking
             cert-manager to renew a certificate. KeyCensus can make those calls, in three steps. An agent or a
             person proposes the fix for a finding, and KeyCensus picks the action and its target from the
             inventory, never from text. A person approves it by signing the exact request with their own key,
             which the agent does not have. Then the run checks the signature, the allow-list, the scope and the
             expiry, reads the live state again, and makes the one call.""",
        "Actions after approval",
    )
)

S.append(
    seg(
        s.doc(D / "ACTIONS.md", "## Credentials of its own", upto="## Use it", name="actions-credentials"),
        """Each action runs with credentials that belong to KeyCensus, last minutes, and can do that one
             thing: a Vault role issues short-lived AWS credentials or a Kubernetes token, and the lease is
             revoked as soon as the action is done. It never uses a person's AWS profile or kubeconfig. Every
             proposal, approval, refusal and run goes in the audit log, and one setting, actions enabled false,
             turns all of it off.""",
    )
)

S.append(
    seg(
        s.points(
            "The series in one screen",
            [
                "<b>Configure</b> sources with credential references; <code>doctor</code> until complete",
                "<b>Scan</b> on a schedule; read the <b>report</b> top down; tune findings with a <b>policy pack</b>",
                "<b>Plan</b> the post-quantum move with <code>pqc-plan</code>; <b>own</b> the work with triage and tickets",
                "<b>Prove</b> it with signed scans; let agents <b>ask</b>, and <b>propose</b> fixes a person signs",
            ],
            name="summary",
        ),
        """That is the whole of KeyCensus. Configure sources with credential references, and run doctor until
    every source is complete. Scan on a schedule, read the report top down, and tune findings with your own
    policy pack. Plan the post-quantum move with pqc-plan, and turn findings into owned work with triage and
    tickets. Prove it with signed scans. Let agents ask questions, and propose the few fixes KeyCensus can
    make, each one signed by a person before it runs. Thank you for watching the series.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "outputs-automation-and-ai-agents",
        "title": "KeyCensus training 11: Outputs, automation and AI agents",
        "description": (
            "The CycloneDX CBOM, SARIF and Dependency-Track, Prometheus metrics and keycensus serve, signed "
            "scan evidence with Ed25519 and ML-DSA-65, offline scans, CI exit codes, the Helm chart, and "
            "MCP access for AI agents, and actions after approval."
        ),
        "links": [
            "MCP: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/MCP.md",
            "Actions: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/ACTIONS.md",
        ],
    },
    S,
)
