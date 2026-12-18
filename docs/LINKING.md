# SBOM ↔ CBOM linking — which application uses which key

A CBOM lists your cryptography. An SBOM lists your software. Neither answers the question that
matters at 2 a.m.: *this key is weak / expiring / compromised — which applications break?*
keycensus builds that edge and puts it in every output.

## Three kinds of evidence

**1. What the key store already knows (inferred, automatic).** Collectors record who is allowed to
use each key on `asset.used_by`:

| Source | Evidence | `via` |
|---|---|---|
| AWS KMS | grants (`GranteePrincipal`) and key-policy `Allow` principals (root and `*` excluded; `Service` principals kept) | `grant:<name>`, `key-policy:<sid>` |
| Google Cloud KMS | IAM bindings on the CryptoKey for crypto roles (`cryptoKeyEncrypterDecrypter`, `signerVerifier`, …) | `iam:<role>` |
| HashiCorp Vault | ACL policies granting `transit/<encrypt\|decrypt\|sign\|verify\|hmac\|keys\|…>/<key>` (exact or glob) | `vault-policy:<op>` |
| CipherTrust Manager | `application` and `owner` on the key | `ctm-application`, `ctm-owner` |
| Microsoft AD CS | the requester of each issued certificate (`CORP\web01$`, `CORP\jdoe`), from the CA database export | `enrollment` |

Each needs one extra read permission (`kms:ListGrants` + `kms:GetKeyPolicy`, `getIamPolicy`,
`sys/policies/acl`); when denied the collector carries on with an empty list. Turn off with
`include_consumers: false` / `include_iam: false` / `include_policies: false`.

**2. What you declare (config, optionally backed by SBOMs).**

```yaml
applications:
  - sbom: sboms/payments-api.cdx.json     # CycloneDX JSON; name/version/purl/bom-ref from metadata.component
    owner: payments-team                  # else metadata.component.supplier.name
    pci_scope: true                       # its keys protect PAN: in the PCI DSS scope section (PCI-SCOPE.md)
    risk: {classification: pci, confidential_years: 10}   # for the migration order (PQC-TIMELINE.md)
  - sbom: sboms/batch-reporting.spdx.json # SPDX 2.2/2.3 JSON works too; identity from the DESCRIBES package
    uses:                                 # selectors: keys AND-ed inside one entry, entries OR-ed
      - {source: luna-payments, name: "pan-*"}
      - {source: aws-prod, tag: {app: payments}}
      - {principal: "arn:aws:iam::*:role/payments-api*"}     # glob over inferred used_by ids
      - {kind: certificate, name: "*.payments.example.com"}
  - name: auth-service                    # no SBOM yet: still worth declaring
    uses: [{source: vault-prod, name: "jwt-*"}]
  - name: batch-reporting                 # no selectors: relies on automatic matching
linking:
  auto_match: true                        # default
```

Selector keys: `source`, `source_type`, `name`, `native_id`, `id`, `kind`, `algorithm`, `tag`
(mapping, every pair must match), `principal` / `used_by` (glob over inferred consumer ids). Globs
are case-insensitive `fnmatch`.

**Automatic matching** links an asset to an application when an inferred consumer id contains the
application's name as a whole token — `arn:aws:iam::123:role/payments-api` ↔ `payments-api`, Vault
policy `batch_reporting` ↔ `batch-reporting`. It is how an application with an SBOM but no selectors
still gets its keys; disable it with `linking.auto_match: false` if your naming is not that tidy.

**3. What the audit logs show (observed).** From 0.19.0, keycensus reads CloudTrail, the Vault audit
device, Key Vault `AuditEvent` logs and Google Cloud Audit Logs and records, per key, who actually called it,
how often and when, as `observed_use`. It is kept apart from `used_by` and `applications`, and each caller is
compared with `used_by`. See [OBSERVED-USE.md](OBSERVED-USE.md).

## What you get

* `inventory.json`: an `applications` list (name, version, purl, owner, SBOM serial, matched asset ids
  and *why* each matched) and `applications` / `used_by` on every asset; summary gains `applications`,
  `assets_linked`, `assets_unlinked`.
* `cbom.json`: one `application` component per application (bom-ref/purl from its SBOM, the SBOM
  referenced under `externalReferences[type=bom]`) with `dependencies[].dependsOn` → its crypto assets.
  Dependency-Track and any CycloneDX tool then show the graph; keys carry
  `keycensus:application` and `keycensus:usedBy:*` properties.
* `report.html`: an **Applications** table (linked assets, findings, worst severity — the blast
  radius) and a *Used by* column on every asset.
* `inventory.csv`: `applications` and `used_by` columns.
* Prometheus: `keycensus_application_assets{application,owner}`,
  `keycensus_application_worst_finding` (0 none … 5 critical), `keycensus_assets_unlinked`.
* Diff mode watches `applications` and `used_by`, so "this key gained a consumer" is a reported change.
* A finding, `unlinked-asset` (info by default), for every key/certificate no declared application
  claims — the orphan-key list an audit asks for. Only evaluated when `applications:` exist.

## Owners from the CMDB

Most organizations already record applications and their owners in a CMDB. keycensus reads a ServiceNow
export (CSV, or the JSON a table API call returns) and links each asset to the application it belongs to:

```yaml
cmdb:
  file: exports/cmdb_ci_business_app.csv
  tag_keys: [app, application, app_id]    # asset tags that name the application (the default list is longer)
  fields:                                 # only to change the column names it looks for
    owner: [owned_by, support_group]
```

| Field | Columns read by default (the first with a value) |
|---|---|
| name | `name`, `u_application_name`, `display_name` |
| owner | `owned_by`, `managed_by`, `u_owner`, `owner`, `support_group`, `assignment_group` |
| ids | `number`, `u_application_id`, `app_id`, `correlation_id`, `sys_id` (all of them) |
| hostnames | `host_name`, `fqdn`, `u_hosts`, `hosts`, `hostnames`, `ip_address`, `url` (all; lists split on commas, semicolons, spaces) |
| classification | `data_classification`, `u_data_classification`, `classification`: the application's data classification for the post-quantum migration order ([PQC-TIMELINE.md](PQC-TIMELINE.md#migration-order)) |
| cloud accounts | `u_cloud_account`, `cloud_accounts`, `account_id`, `u_aws_account`, `u_azure_subscription`, `subscription_id`, `u_gcp_project`, `project_id` |

An asset matches a row by hostname (endpoint `host:port`, certificate SANs and CN), by cloud account (the
account, subscription or project in its ARN or resource id), or by tag (an asset tag in `tag_keys` equal to
the row's name or an id). One matching row links it, with the CMDB owner. Two or more is ambiguous, and
keycensus does not pick: the report lists each ambiguous asset with every candidate and why it matched.
Assets nothing matches, and no `applications:` entry claims, are listed as unmatched.

The report's "Owners from the CMDB" section has the three counts and both lists; `inventory.json` has
them under `cmdb`, and the scan summary prints one line. Matched assets carry the application like any
other link, so triage plans name the CMDB owner ([TRIAGE.md](TRIAGE.md)). A missing or unreadable export
does not fail the scan: the section says what went wrong.

## Link helper in the report

The report lists the keys and certificates no application claims under "Link an asset to its
application". Pick one, type the application and owner, and copy the entry it writes:

```yaml
applications:
  - name: "payments-api"
    owner: "payments-team"
    uses:
      - {id: kc-7e00240af963}  # legacy.batch in app-certs
```

Paste it into the config (merging with an application you already have) and the next scan, or
`keycensus link`, links the asset and clears its `unlinked-asset` finding. The page only writes text.

## Commands

```bash
keycensus scan -c keycensus.yml -o out                          # links during the scan
keycensus link -c keycensus.yml -i out/inventory.json -o out2   # re-link a saved scan (new SBOMs, no rescan)
keycensus link -c keycensus.yml -i out/inventory.json --sbom sboms/new-service.cdx.json -o out2
```

`link` is for the common case where SBOMs change every build and HSM scans happen nightly.

## SBOM formats

Both major formats are read, and the format never changes which keys an application links to — only
where the identity comes from.

| | CycloneDX JSON | SPDX 2.2 / 2.3 JSON |
|---|---|---|
| Application identity | `metadata.component` | the package the document **DESCRIBES** |
| name / version | `name`, `version` | `name`, `versionInfo` |
| purl | `purl` | `externalRefs` entry with `referenceType: purl` |
| owner | `supplier.name` | `supplier`, else `originator` — `"Organization: ACME (a@b)"` is unwrapped to `ACME` |
| ref | `bom-ref` | `SPDXID` |
| serial | `serialNumber` | `documentNamespace` |

The DESCRIBES relationship matters: an SPDX document's `name` is usually the *file*
(`payments-api-sbom`), and its first package is often a dependency. keycensus reads
`relationships` for `DESCRIBES`, falls back to the SPDX 2.2 `documentDescribes` shorthand, then to
the single package when a document has exactly one — and only then to the document name.

Anything you set explicitly in `applications:` still wins over the document, in both formats.

## Limits, honestly

* CycloneDX **JSON** and SPDX 2.2/2.3 **JSON** are read; XML and SPDX tag-value are not (convert with
  `syft convert` or `cyclonedx-cli`). Only the root component/package is used for identity; the rest
  are counted, not matched.
* Inferred consumers are *authorisations*, not observed use: a role that may use a key is listed
  whether or not it ever did. That is still what an auditor wants (least privilege). For who actually used a
  key, add the key store's audit log ([OBSERVED-USE.md](OBSERVED-USE.md)).
* PKCS#11 has no notion of a consumer; declare those keys explicitly.
