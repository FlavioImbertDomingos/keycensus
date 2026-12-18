# PCI DSS scope: 4.2.1.1 and 12.3.3

PCI DSS 4.0.1 asks for two inventories that cover only what protects cardholder data:

- **4.2.1.1**: the trusted keys and certificates that protect PAN in transit, kept current;
- **12.3.3**: the cipher suites and protocols in use, reviewed at least once a year, with a plan for the
  deprecated ones.

keycensus finds everything, but it cannot know which systems carry PAN. You say so with tags, and keycensus
builds both inventories from what you tagged. It never assumes the rest is out of scope.

## Tag what carries PAN

```yaml
sources:
  - name: payments-edge
    type: tls
    endpoints: ["pay.example.com:443", "api.example.com:443", "status.example.com:443"]
    pci_scope_endpoints: ["pay.example.com:*", "api.example.com:*"]   # only these carry PAN
  - name: luna-payments
    type: pkcs11
    module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
    token_label: payments-partition
    pci_scope: true                     # everything this source finds
  - name: marketing-site
    type: tls
    endpoints: ["www.example.com:443"]
    pci_scope: false                    # reviewed: no PAN here

applications:
  - name: payments-api
    sbom: sboms/payments-api.cdx.json
    pci_scope: true                     # and every key or certificate linked to it
```

| Setting | Where | Effect |
|---|---|---|
| `pci_scope: true` | any source | every asset the source finds is in scope |
| `pci_scope: false` | any source | every asset is tagged out of scope: you reviewed it |
| `pci_scope_endpoints: [patterns]` | any source | assets whose location or name matches a pattern (`*` and `?` wildcards) are in scope; on `tls` and `network` sources that is the endpoint and the certificates it serves |
| `pci_scope: true` / `false` | an application | the assets linked to it ([LINKING.md](LINKING.md)) are in, or out |

The tag is stored on each asset as `tags.pci_scope` (`in` or `out`). An asset is in scope when its source or
endpoint is tagged in, or an in-scope application uses it. It is out only when it is tagged out, or every
application that uses it is. Everything else is untagged.

## What you get

When anything is tagged, the report has a "PCI DSS scope" section, `inventory.json` has `pci_scope`, the
scan summary prints a `pci:` line, and the MCP `summary` tool gives the counts. Each tagged asset carries
`tag:pci_scope` in the CBOM, so tools downstream can filter on it.

| Part | Contents |
|---|---|
| 4.2.1.1 table | Every in-scope key and certificate: algorithm, purpose (server or client certificate, CA certificate, or the key's purposes), where it is, the applications that use it, expiry, worst finding |
| 12.3.3 table | Every in-scope endpoint and algorithm in use: where, purpose (TLS server, LDAP StartTLS, SSH, used in code), protocol version, cipher suites, key exchange, older versions it also accepts, worst finding |
| Algorithms in scope | A count of each key and certificate algorithm, for the annual review |
| Untagged | How many assets and endpoints nobody tagged in or out, and the endpoint names. While any endpoint is untagged the section says the scope is not complete |

## Why untagged is not "out"

An assessor will ask how you know the endpoints you left out carry no PAN. An untagged endpoint is one
nobody has answered that question for, so keycensus counts it and lists it instead of dropping it. Tag
each one in or out, and the section reads "every endpoint is tagged". The `network` collector, which finds
endpoints nobody listed, is the usual source of untagged ones; that is the point of running it.

The 12.3.3 plan for deprecated protocols and algorithms is the findings on the in-scope assets, and the
post-quantum dates in the report's "Post-quantum readiness" section, with the applications in migration
order (`keycensus pqc-plan`, [PQC-TIMELINE.md](PQC-TIMELINE.md#migration-order)). `keycensus triage` turns
the findings into plans ([TRIAGE.md](TRIAGE.md)) and `keycensus tickets` into tracked Jira or ServiceNow
tickets, with an OSCAL POA&M for the assessor ([TICKETS.md](TICKETS.md)).
