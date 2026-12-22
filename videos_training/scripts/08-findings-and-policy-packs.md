# KeyCensus training 8: Findings and policy packs

What a KeyCensus finding contains, every rule and its severity, writing your own versioned policy pack with cryptoperiods, dates and schedules, validating and comparing packs, the P-256 CA changes in Windows and the browsers, whose fix each finding is, and failing a CI job on findings.

## Welcome

Screen: `01-title.png`

Every finding in KeyCensus comes from a rule in a policy pack. In this episode you will see what a finding contains, the rules and their severities, how to write your own pack, how to check and compare packs before rolling them out, and how to use a pack as a gate in CI.

## A finding

Screen: `02-finding.png`

Take the first finding. It has a severity, a title, the asset and its source, and a detail line that says exactly what was seen: this certificate expired 35 days ago. Under what to do is the remediation. On the right are the controls it maps to. Behind the scenes it also records the rule, the pack and version that produced it, and whose fix it is.

## The rules

Screen: `03-rules.png`

keycensus rules lists every rule in a pack with its severity and whether it is on. There are rules for weak algorithms and key sizes, rotation and cryptoperiods, certificate expiry and validity, key protection, TLS and SSH, the quantum rules, private key files, code, payment HSMs, crypto libraries, and the P-256 CA changes in Windows and the browsers. Most are on by default; a few, such as ignore without reason, are off until you turn them on.

Screen: `04-why.png`

The severities follow one idea: how soon you must act. Critical means something is failing now, such as an expired certificate. High means a control is failed outright, such as a broken algorithm or a weak key; an assessor will write it up. Medium means a control is at risk or there is a real security gap, such as overdue rotation or an exportable key. Low is hygiene, to fix in the next change window. And info is the inventory facts an assessor wants to see you know.

Screen: `05-quantum-rules.png`

The quantum rules deserve a word. A quantum-vulnerable key that encrypts or wraps other keys is medium, because data recorded today can be decrypted later: harvest now, decrypt later. A signing-only key is low, because a forged signature only matters once a quantum computer exists. Classical key exchange on an endpoint is medium, and a hybrid exchange is informational: allowed, but temporary.

## Your own pack

Screen: `06-pack.png`

Now your own pack. A pack lists only what it changes, and extends the default. It has a name, a version you bump on every change, the date it takes effect, a review date, and an owner. Here we set shorter cryptoperiods, which the default puts at 365 days for symmetric keys and 730 for asymmetric, make overdue rotation high with the reason written down, add a schedule that raises quantum-vulnerable encryption to high from 2028, and treat software keys as medium.

Screen: `07-settings.png`

Each rule can be switched off, re-graded, given a start date, stepped up on a schedule, limited to some sources or kinds, mapped to your own control IDs and references, and given a rationale for reviewers. Cryptoperiods and certificate thresholds are replaced wholesale when present: your numbers are the numbers. That policy file is also the documented cryptoperiod PCI DSS 3.7.4 asks for.

## Check, compare, preview

Screen: `08-validate.png`

Before rolling a pack out, validate it. A pack with an unknown rule, setting, severity or date is refused, with the closest rule name suggested. That matters: a typo in a rule name used to switch nothing off, and nobody would notice.

Screen: `09-diff.png`

policy diff shows what a new pack changes compared with another, setting by setting. Put that in the change request, so reviewers see exactly which thresholds and severities move.

Screen: `10-asof.png`

policy show prints a pack: its version, dates, references and every rule. With as-of, it shows what the pack does on any date, so you can preview a schedule. On the first of February 2028 this pack is past its review date, and KeyCensus says so.

Screen: `11-records.png`

Every scan records the pack it used: name, version, a digest of the merged pack, its dates, and the date the rules were evaluated on. Every finding records the pack and version too. The digest changes with any edit, so a pack edited without a version bump still shows up as a policy change in a diff.

Screen: `12-builtin.png`

Two packs are built in. Default is a conservative reading of PCI DSS 4.0.1 and the NIST publications, with severities that do not change with the date. nist-pqc is the default plus NIST IR 8547's dates: from 2031 quantum-vulnerable encryption and key exchange become high, and from 2036 critical.

## The P-256 CA change

Screen: `13-chrome.png`

One rule is about a set of dated changes. Windows stops trusting P-256 root certificates on the twenty-third of February 2027, and Chrome, Edge, Firefox and Apple stop trusting CA keys on the P-256 curve on the fifteenth of March. KeyCensus carries the list of affected CA keys and which root programs trust each, walks each certificate's chain, and raises chrome-p256-ca with the clients that will reject it and when: high now, critical from the first of those dates.

## Whose fix

Screen: `14-fixowner.png`

Each finding also says whose fix it is: yours, a public CA's, the operating system vendor's, or a product vendor's, with the reason. The test is narrow on purpose: anything it does not recognise is yours. Certificates you add to a trust store yourself stay yours, and so do CA certificates an administrator or Group Policy added to a system store, unless a public CA runs them.

## A CI gate

Screen: `15-ci.png`

Finally, a pack is also a gate. scan with fail-on critical exits with code 1 when any finding is at least that severe, so a pipeline can stop. Episode eleven covers the other exit codes, for new findings and for incomplete scans.

## Summary

Screen: `16-summary.png`

To remember: every finding names its rule, pack and version. Your own pack lists only what it changes; validate it, diff it and preview it before rollout, and write down why each setting is what it is, because the pack is your documented policy. Next episode: post-quantum planning.
