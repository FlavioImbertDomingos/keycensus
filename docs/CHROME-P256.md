# The P-256 CA distrust: Windows, Chrome, Edge, Firefox and Apple

In December 2026 every major root program announced that it will stop trusting CA keys that use ECDSA P-256
(secp256r1). The server's own key is not affected by any of them; a P-256 server key under a P-384 or RSA
chain is fine.

| Client | Date | What it stops trusting | Announcement |
|---|---|---|---|
| Windows | 2027-02-23 | P-256 root certificates in the Microsoft Trusted Root Program | [Microsoft](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) |
| Chrome 164 and later | 2027-03-15, 00:00 UTC | a TLS server certificate when any CA certificate in its chain to a Chrome Root Store root (root, intermediate or cross-certificate) has a P-256 key | [Chrome Root Program](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) |
| Edge, and apps built on WebView2 | by 2027-03-15 | any site certificate that chains to a CA with a P-256 key (Microsoft's root store) | [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) |
| Firefox | 2027-03-15 | intermediate and root certificates with a P-256 key, in publicly trusted chains | [Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) |
| Apple (Safari, iOS and macOS apps) | 2027-03-15 | every CA certificate in the Apple Root Program with a P-256 key, for every trust purpose (Apple also stops those keys signing new certificates from 2027-01-15) | [Apple Root Program Policy 2.1, section 1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) |

Windows comes first and only covers roots: a chain that ends in a P-256 root in Microsoft's program breaks in
Windows applications (anything using the Windows certificate store) three weeks before the browsers, while a
P-256 intermediate under an RSA or P-384 root is left to the browsers' date.

The rule `chrome-p256-ca` finds what all of this touches. It keeps Chrome's name, which came first, so
policy packs and baselines that name it keep working.

## What gets a finding

| Finding on | When |
|---|---|
| A certificate (TLS endpoint, file, Kubernetes secret, CT, AD CS, Vault, Key Vault, OS store) | its issuing CA key, or a CA key above it that keycensus can see, is a P-256 key that a root program trusts |
| A CA certificate held in a file, a store or a secret | it has a P-256 key and a root program trusts it, so every chain it is deployed in fails |
| A P-256 root in a Windows root store that no program trusts | `p256-private-root` (info): Microsoft has not said whether Windows' change reaches roots added by Group Policy or by hand |

The title names each client that rejects the chain and its date, earliest first, for example "Chain no longer
trusted: Windows on 2027-02-23; Chrome, Edge (and WebView2 apps), Firefox and Apple (Safari, iOS and macOS
apps) on 2027-03-15". A client is named only when its own root program trusts the P-256 CA, and Windows only
when that CA is a root. The detail names the CA and its owner, and any other P-256 CA higher in the chain; on
a CA certificate it says how many certificates in the inventory chain to it.

Severity is high, and critical from the earliest date that applies to the chain: 2027-02-23 for a chain
Windows rejects, 2027-03-15 otherwise (a `schedule` in the default policy pack; a pack that re-grades the
rule wins). `keycensus triage` dates the fix by the same earliest date. A certificate that expires before
the date still gets the finding, with a note: its renewal from the same CA will be affected.

A private CA is outside every program's rule: an AD CS hierarchy or an internal root that no public root
signed gets no `chrome-p256-ca` finding, even with P-256 keys.

## How keycensus knows a CA key is P-256 and publicly trusted

* `keycensus/data/chrome-p256-cas.json` lists the publicly trusted P-256 CA keys and, for each, the root
  programs that trust it (`programs`: chrome, microsoft, mozilla, apple). It is built from CCADB's
  certificate records (each program's status, revocation, key identifiers) and the certificates themselves
  (CCADB's PEM reports and the Chrome Root Store), so the key type is read from each certificate where
  CCADB publishes it. Certificates that share a key (cross-signs, re-issues) are one entry. A certificate
  matches by its authority key identifier, or a CA certificate by its public key.
* The same file holds the key identifiers of every CA each program trusts. A P-256 CA that keycensus finds
  itself and that was issued by one of them counts as public for that program, which catches CAs that
  started issuing after the list was built.
* The TLS collector records every CA certificate the server sends (Python 3.13 and later, which the container
  image and the binaries use). Those intermediates are in the inventory, linked to the server's certificate
  by `issued-by`, and the finding goes on the server's certificate, not on each copy of the intermediate.
* keycensus walks each certificate up through the CA certificates it holds and through the list, by key
  identifier, until it reaches a root, collecting every publicly trusted P-256 CA key on the way.

To refresh the list: `python packaging/chrome/update_p256_cas.py > keycensus/data/chrome-p256-cas.json`.
The script prints, per program, how many P-256 CA keys and roots it found. A list built before 0.29 holds
Chrome's trust only; findings from it say so and name Chrome alone until it is rebuilt.

## Checking your sites

```
keycensus init -s tls          # asks for the endpoints, then scans
```

or add them to a config:

```yaml
sources:
  - name: public-sites
    type: tls
    endpoints: [www.example.com:443, api.example.com:443]
  - name: public-certs
    type: ct
    domains: [example.com]       # every certificate issued for your domains, found or not
```

The `ct` source matters here: it finds certificates for hosts nobody listed, and each one is matched by its
authority key identifier against the list.

## Fixing it

Reissue from a chain whose CA keys are P-384 or RSA 3072 or larger, and deploy the new intermediate with the
certificate. Most CAs offer one: for ACME clients it is usually a key type or a preferred chain setting, and
some CAs move their ECDSA issuance to new P-384 intermediates on their own (Google Trust Services has said it
will). These programs still accept a P-256 key in the server certificate itself, but NIST
disallows new signatures with one after 2027, so plan for P-384 or RSA 3072 there too. Run `keycensus diff` after the change: the findings clear.

## Limits

* Chrome builds its own path and can choose a different one from the chain a server sends (cross-signs).
  keycensus checks the CA keys it can see: the served chain, the CA certificates in the inventory and the
  list. A P-256 CA that appears only in a path Chrome builds from its own store, above an RSA or P-384 CA,
  would be missed; the CT measurement in the announcement's wake found none.
* On Python 3.11 and 3.12 the TLS collector sees only the server's certificate. Matching by authority key
  identifier against the list still works; CAs newer than the list are then missed.
* The list is a snapshot. Chrome's announcement says more algorithms or key sizes may follow, possibly with
  less notice; this rule covers P-256 CA keys only.
* Each client's own path building, cross-signs and its handling of locally added roots differ. keycensus
  reports what each root program announced, against the chain it can see; test the clients that matter to
  you before the dates.
