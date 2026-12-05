# Chrome's distrust of P-256 CA keys

From 00:00 UTC on 2027-03-15, Chrome 164 and later reject a TLS server certificate when any CA certificate in
its chain to a Chrome Root Store root has an ECDSA P-256 key. That covers roots, subordinate CAs and
cross-certificates, and every certificate whatever its issue date: a certificate issued today by a P-256 CA
stops working on that date. The server's own key is not affected; a P-256 server key under a P-384 or RSA
chain is fine. ([Chrome Root Program announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o))

The rule `chrome-p256-ca` finds what that touches.

## What gets a finding

| Finding on | When |
|---|---|
| A certificate (TLS endpoint, file, Kubernetes secret, CT, AD CS, Vault, Key Vault) | its issuing CA key, or a CA key above it that keycensus can see, is a P-256 key Chrome trusts |
| A CA certificate held in a file or secret | it has a P-256 key and Chrome trusts it, so every chain it is deployed in fails |

Severity is high until 2027-03-15 and critical from then on (a `schedule` in the default policy pack; change
it like any rule). The detail names the CA and its owner. A certificate that expires before the date still
gets the finding, with a note: its renewal from the same CA will be affected.

A private CA is outside Chrome's rule: an AD CS hierarchy or an internal root that no public root signed
gets no finding, even with P-256 keys.

## How keycensus knows a CA key is P-256 and publicly trusted

* `keycensus/data/chrome-p256-cas.json` lists the 323 P-256 CA keys Chrome trusts (as of 2026-12-05): built from
  CCADB's certificate records (Chrome status, revocation, key identifiers) and the certificates themselves
  (CCADB's PEM report and the Chrome Root Store), so the key type is read from each certificate. Certificates
  that share a key (cross-signs, re-issues) are one entry. A certificate matches by its authority key
  identifier, or a CA certificate by its public key.
* The same file holds the key identifiers of every CA Chrome trusts. A P-256 CA that keycensus finds itself
  and that was issued by one of them counts as public, which catches CAs that started issuing after the list
  was built.
* The TLS collector records every CA certificate the server sends (Python 3.13 and later, which the container
  image and the binaries use). Those intermediates are in the inventory, linked to the server's certificate
  by `issued-by`, and the finding goes on the server's certificate, not on each copy of the intermediate.
* keycensus walks each certificate up through the CA certificates it holds, by key identifier, until it
  reaches a P-256 CA key Chrome trusts or a root.

To refresh the list: `python packaging/chrome/update_p256_cas.py > keycensus/data/chrome-p256-cas.json`.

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
will). The server's P-256 key can stay. Run `keycensus diff` after the change: the findings clear.

## Limits

* Chrome builds its own path and can choose a different one from the chain a server sends (cross-signs).
  keycensus checks the CA keys it can see: the served chain, the CA certificates in the inventory and the
  list. A P-256 CA that appears only in a path Chrome builds from its own store, above an RSA or P-384 CA,
  would be missed; the CT measurement in the announcement's wake found none.
* On Python 3.11 and 3.12 the TLS collector sees only the server's certificate. Matching by authority key
  identifier against the list still works; CAs newer than the list are then missed.
* The list is a snapshot. Chrome's announcement says more algorithms or key sizes may follow, possibly with
  less notice; this rule covers P-256 CA keys only.
