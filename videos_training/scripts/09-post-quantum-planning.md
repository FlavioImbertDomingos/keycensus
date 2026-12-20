# KeyCensus training 9: Post-quantum planning

The post-quantum deadlines (NIST IR 8547, EO 14412, PCI DSS 12.3.3), how KeyCensus classifies every key and endpoint, the dates table in the report, hybrid key exchange, and a migration order per application with keycensus pqc-plan and Mosca's inequality.

## Welcome

Screen: `01-title.png`

Most organizations know they must move to post-quantum cryptography. Few know what to move first. This episode goes from the dates that drive the work, to how KeyCensus classifies every key and endpoint, to a migration order per application with the reasons written down.

## The dates

Screen: `02-timeline.png`

Start with the dates. NIST published the post-quantum standards, ML-KEM, ML-DSA and SLH-DSA, in August 2024. PCI DSS 12.3.3 has required a cryptographic inventory since March 2025. US Executive Order 14412 moves federal high-value systems to post-quantum key establishment by the end of 2030 and signatures by the end of 2031. And the final NIST IR 8547 deprecates RSA, elliptic-curve and Diffie-Hellman after 2030 and disallows them after 2035, at every key size. Each row says whether it is binding and what KeyCensus gives you for it.

## Classes

Screen: `03-classes.png`

Every key, certificate and endpoint gets a quantum class. Quantum-vulnerable covers RSA, elliptic-curve and Diffie-Hellman at any size. Hybrid is classical plus ML-KEM key exchange: allowed, but temporary. Quantum-safe covers the new standards and strong symmetric crypto. Classically weak is already broken today. And reduced is AES-128 and AES-192, a note for data that must stay secret for decades; NIST does not ask you to move off them, so you can switch that rule off.

## In the report

Screen: `04-report-pq.png`

In the report, the readiness bar shows the share of each class. Below it, the dates table counts what has to move by each deadline. A key that encrypts falls due in 2030, at the key establishment date, because data copied today can be read later. A signing key falls due in 2031. Everything quantum-vulnerable is disallowed after 2035. Still valid on the date counts keys and certificates that will still be in service when the deadline passes, so normal renewal will be too late for them.

Screen: `05-rows.png`

The documentation spells out exactly what each row counts. Two choices worth knowing. CA certificates are counted apart from the headline percentage, because most belong to a public CA: replace the ones you run, and the rest move when your CA does. And a key that both signs and decrypts falls due at the earlier date. The same numbers are exported as Prometheus metrics, so you can alert when anything still waits on the 2030 date with a year to go.

Screen: `06-hybrid.png`

For endpoints, the question is key exchange. TLS 1.3 groups and SSH key exchange are read directly. A hybrid such as X25519MLKEM768 meets the 2030 date and gets an informational finding, so the second move, to ML-KEM alone, stays on the plan. A classical exchange is medium, because recorded traffic is the harvest-now, decrypt-later case.

## Migration order

Screen: `07-plan.png`

Now the order. keycensus pqc-plan ranks applications, not keys, because applications are what teams migrate. Here, auth-service is next: one key-establishment key, a large effort across three places including an HSM, and only one year of margin. Each line under it is a reason. Payments-api, despite holding card data, ranks later, because its key-establishment keys are already post-quantum, and only one signing key remains.

Screen: `08-mosca.png`

The ranking applies Mosca's inequality to each application. X is how long its data must stay confidential, Y is how long the move will take, and Z is the years until a quantum computer can break the cryptography. If X plus Y is more than Z, data recorded today will still matter when it can be read: start now. Signatures cannot be forged after the fact, so signing keys only need to move before Z. The table shows where each input comes from when you do not declare it.

## Declaring risk

Screen: `09-risk.png`

Values you do not declare are assumed, and the plan names every assumption. Declare them under the application's risk block: data classification, years confidential, exposure, and whether a post-quantum replacement is supported, planned or unsupported. The CMDB's data classification also feeds in. A plan built on declared values is one you can defend to an assessor or a board.

Screen: `10-plan2032.png`

Z is a planning assumption, not a prediction, so test it. With crqc-year 2032, auth-service moves to start now: five years of confidentiality plus three years of work is eight, past the six years left. Run the plan with a pessimistic year in your board pack, and show which applications change.

## Summary

Screen: `11-summary.png`

To remember: key establishment by 2030, signatures by 2031, and nothing quantum-vulnerable after 2035. Encryption and key exchange come first, because of harvest now, decrypt later. pqc-plan ranks applications and shows its assumptions; declare risk to replace them. And the nist-pqc pack raises the severities as the dates arrive. Next episode: turning findings into work with triage, tickets, PCI scope and owners.
