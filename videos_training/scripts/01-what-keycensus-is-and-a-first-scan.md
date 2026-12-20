# KeyCensus training 1: What KeyCensus is, and your first scan

What KeyCensus does, why a cryptographic inventory matters now (PCI DSS 4.0.1 requirement 12.3.3 and the NIST IR 8547 post-quantum dates), how to install it, and a first scan of the demo estate, read line by line.

## Welcome

Screen: `01-title.png`

Welcome to the KeyCensus training series. In this first episode you will see what KeyCensus is for, run it against a demo estate, and read what it tells you. Every later episode goes deeper into one part of what you see here.

## The problem

Screen: `02-problem.png`

Here is the problem. Keys and certificates are spread across hardware security modules, cloud key services, Vault, files on servers, source code, load balancers and Kubernetes. Most organizations cannot say how many they have, where they are, or which application breaks if one of them is revoked. Two deadlines make that urgent. PCI DSS 4.0.1 requirement 12.3.3 asks for an inventory of the cipher suites and protocols in use, reviewed at least once a year, and it has been in force since March 2025. And NIST IR 8547 deprecates RSA, elliptic-curve and Diffie-Hellman cryptography after 2030 and disallows it after 2035, because a large quantum computer could break it. You cannot plan a migration for keys you have not counted.

## How it works

Screen: `03-flow.png`

KeyCensus works in four steps. It reads from sources, twenty-two kinds of them, from HSMs and cloud key services to files, code and network endpoints. It turns everything it finds into one inventory, with a record per key, certificate, protocol or library, and it keeps track of how much of each source it actually reached. It analyses that inventory against a versioned policy pack, the post-quantum dates, and who uses each key. Then it writes the outputs people use: an HTML report, a CycloneDX cryptographic bill of materials, a spreadsheet export, and more.

Screen: `04-map3d.png`

This is the same picture as a 3D map, which ships with the documentation. Sources sit on the ground floor, the inventory above them, then evidence and analysis, and the outputs at the top. You can open it from the README, turn it, and click any stop to see what it does.

Screen: `05-safe.png`

A tool that touches every key store has to be safe to run. KeyCensus is read-only toward all of them: it lists keys and reads their metadata, and it never uses, exports or changes a key. Each source has a least-privilege grant ready to deploy, in the deploy folder of the repository. Credentials stay out of the config file: each one can come from an environment variable, a file, or a secret store such as Vault or AWS Secrets Manager, and an inline value is only a last resort. The only thing KeyCensus can write is a ticket in Jira or ServiceNow, and only when you ask for it with the apply flag.

## Install

Screen: `06-install.png`

To install it on a Mac or on Linux, use the Homebrew tap, or pipx with Python 3.11 or later. The extras in brackets pull in the client libraries for each kind of source; all takes every one, or you can name only the ones you need, such as vault or aws. There are also single-file binaries on the releases page, a container image, and a Helm chart for Kubernetes. Episode two covers configuration and the guided setup.

## The demo estate

Screen: `07-demo-up.png`

The fastest way to see it working is the demo. Clone the repository and run docker compose up. You need nothing else: no HSM, no cloud account and no licence. After about a minute, the report is at localhost port 9742.

Screen: `08-demo-sources.png`

The demo uses real code paths with stand-in backends. A real PKCS#11 token, using SoftHSM, seeded with eight keys. A real Vault dev server with Transit keys and a PKI mount. An AWS emulator called moto, which the real AWS client library cannot tell apart from AWS. A mock Voltage export. A folder of deliberately flawed certificate files. And one HTTPS endpoint. Each one is planted with problems, so every kind of finding shows up.

Screen: `09-config.png`

This is the demo's configuration file. It names a policy pack, and then lists the sources. Each source has a name you choose, which shows on every asset it finds, a type, and options for that type. Look at the PIN for the HSM: the file holds only the name of an environment variable, pin underscore env, never the PIN itself. That pattern is the same for every credential.

## Running a scan

Screen: `10-scan-run.png`

Now run a scan by hand. Inside the demo container, keycensus scan takes the config file and an output folder. Each source runs on its own, so a broken one is reported and the rest still finish. Then the applications declared in the config are linked to the keys they use, and four files are written.

Screen: `11-scan-summary.png`

The summary starts with counts. Forty-six assets: thirty-four keys, eleven certificates and one protocol endpoint. Three applications are linked to fourteen of them, and thirty-two are not claimed by any application yet. All six sources completed in full. That line matters more than it looks: if a source were only partly reached, because a permission was missing for example, it would say partial here, and the report would say what was missed.

Screen: `12-scan-findings.png`

Next, the findings by severity: one critical, six high, eighteen medium, forty low and fifty informational. The policy line names the pack and its version, default at 2026.12.5, so every result says which rules produced it. And the PCI line counts the assets tagged as being in PCI DSS scope, and warns that one endpoint is not tagged in or out yet.

Screen: `13-scan-brief.png`

Then comes a plain-language brief for people who do not read finding lists. Seven problems to fix now, with the most serious named: an expired certificate, two RSA-1024 keys, and a private key file every account on the host can read. Plan ahead explains the post-quantum position in one paragraph, and starts with the six keys that encrypt data, because data copied today could be decrypted later. Already done, and checked, close the brief.

Screen: `14-scan-quantum.png`

The quantum block counts what has to move by each date. Four assets already fail today's rules. Six must move to post-quantum key establishment by the end of 2030, seventeen to post-quantum signatures by the end of 2031, and twenty-three by 2035. Below it, the worst findings come first, each with the asset and a one-line title. The rest are in the report.

Screen: `15-outputs.png`

Four files come out of every scan. The HTML report is for people. The inventory JSON file is the source of truth: every other output can be rendered from it again without rescanning. The CBOM is a CycloneDX cryptographic bill of materials that other tools, such as Dependency-Track, can read. And the CSV file has one row per asset for anyone who prefers a spreadsheet. Episode eleven covers the other outputs you can turn on.

## The report

Screen: `16-report-top.png`

Here is the top of the report. The executive summary repeats the brief, and the boxes below it give the counts at a glance. Episode seven walks through every section of this page, one at a time.

## What is next

Screen: `17-series.png`

That is the whole loop: configure sources, scan, and read the result. The rest of the series takes each part in turn: configuration, then the sources in three episodes, the report, findings and policy, post-quantum planning, acting on the results, and finally the outputs, automation and AI agent access. In the next episode, we write a configuration from scratch.
