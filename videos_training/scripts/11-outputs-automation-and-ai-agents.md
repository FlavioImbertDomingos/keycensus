# KeyCensus training 11: Outputs, automation and AI agents

The CycloneDX CBOM, SARIF and Dependency-Track, Prometheus metrics and keycensus serve, signed scan evidence with Ed25519 and ML-DSA-65, offline scans, CI exit codes, the Helm chart, and read-only MCP access for AI agents.

## Welcome

Screen: `01-title.png`

In the last episode of the series we look at everything that leaves KeyCensus: the file formats, the metrics, signed evidence for auditors, running it in CI and Kubernetes, and how an AI agent can answer questions from the inventory without being able to change anything.

## File formats

Screen: `02-cbom.png`

The CBOM is a CycloneDX 1.6 cryptographic bill of materials, or 1.7 if you ask. Each key, certificate, protocol and algorithm is a component with its crypto properties: here a key's type, size, state, dates, whether it is in hardware, and a reference to its algorithm component. KeyCensus properties carry what CycloneDX has no field for, such as the source and the quantum class. Findings become vulnerabilities with their controls. Dependency-Track and other CycloneDX tools read it as it is.

Screen: `03-sarif.png`

SARIF is the format code scanning tools use. Ask for it with the format flag and upload it to GitHub code scanning: code findings, such as a committed key or an ECB call, show on the pull request at the file and line.

Screen: `04-dtrack.png`

keycensus upload dtrack sends the CBOM to OWASP Dependency-Track, where it sits next to each application's SBOM. Dependency-Track keeps the history, so you can see an application's cryptography change version by version.

## Metrics and serve

Screen: `05-metrics.png`

keycensus serve rescans on an interval and serves Prometheus metrics: findings by rule, severity and source, the quantum-vulnerable ratio, days left to each post-quantum date, scan duration and failures, and changes by urgency. A Grafana dashboard ships in the repository. The report, the CBOM and the inventory are served too, but only with a token, or through your identity provider with OIDC; metrics stay public by default.

## Signed evidence

Screen: `06-keygen.png`

For evidence, sign the scan. keycensus keygen creates a signing key pair with two algorithms in it: Ed25519, and ML-DSA-65, the post-quantum signature standard. Point signing at the private key and every scan writes a manifest with the hash of each output, signed with both. Add a timestamp authority and the manifest also gets an RFC 3161 timestamp, which proves when the scan ran.

Screen: `07-verify.png`

Whoever receives the folder runs keycensus verify with the public key. It checks both signatures, then every file's hash. Change one byte of the report and verification fails, naming the file. Hand an assessor the folder and the public key, and the results are evidence, not screenshots. An audit block adds a hash-chained log of every scan, report read and webhook, which keycensus audit verify checks.

Screen: `08-offline.png`

For an air-gapped segment, scan with offline. Only sources that read local files are allowed, and every network connection and DNS lookup is refused while the scan runs, so the result can show it made none. With redact paths, file paths are replaced by stable hashes, so the result is safe to carry out on removable media.

## CI and Kubernetes

Screen: `09-ci.png`

In CI, the exit codes are the interface. Fail on any finding at a severity, on new findings only, on a change that would page, or on a scan that was not complete. Keep the SARIF for code scanning, the CBOM for Dependency-Track, and triage plans or tickets as part of the same job.

Screen: `10-helm.png`

In Kubernetes, the Helm chart runs keycensus serve as a deployment, with the config from a ConfigMap, credentials from a Secret, a ServiceMonitor for Prometheus, and optional read-only RBAC if you want the cluster itself scanned.

## AI agents

Screen: `11-mcp-image.png`

Last, AI agents. keycensus mcp serves the inventory to any assistant or agent that speaks the Model Context Protocol. Here an agent asks what must move before the 2030 post-quantum date, calls the pqc plan tool, and answers from the inventory itself, not from a pasted report.

Screen: `12-mcp-tools.png`

There are nine tools: a summary, search, one asset in full, findings, a rule's explanation, coverage, the post-quantum plan, changes since the last scan, and triage. Every one is read-only, and results are capped so one question cannot flood the model.

Screen: `13-mcp-security.png`

The security design is the point. No tool scans, connects to a key store or writes a file; the server reads one JSON file. The inventory holds no key material. Text from scanned systems, such as a certificate subject or a key label, is treated as untrusted, because whoever controls that system wrote it, and since no tool can act, such text can at worst mislead an answer. Paths can be redacted before anything reaches the model, and every question can be logged in a hash-chained audit log. Findings still come from the policy engine, the same way every time, so they stay evidence.

## Summary

Screen: `14-summary.png`

That is the whole of KeyCensus. Configure sources with credential references, and run doctor until every source is complete. Scan on a schedule, read the report top down, and tune findings with your own policy pack. Plan the post-quantum move with pqc-plan, and turn findings into owned work with triage and tickets. Prove it with signed scans, and let agents ask questions, read-only. Thank you for watching the series.
