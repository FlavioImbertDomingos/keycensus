# Collectors

Each entry under `sources:` in the config has a `name` (your label, becomes the `source`
field on every asset), a `type` (one of the below), and type-specific options.
Secrets are always `*_env` (environment variable), `*_file` (path) or a secret store reference
(`*_vault`, `*_aws_secret`, `*_azure_secret`, `*_gcp_secret`; see [SECRETS.md](SECRETS.md)),
never inline. The permissions each source needs are in [PERMISSIONS.md](PERMISSIONS.md) and `deploy/`.

Every collector runs inside a try/except: one broken source is reported as `error`
in the output and the others still scan. `keycensus scan` exits `2` if any source failed.

Options every source accepts:

| Option | Effect |
|---|---|
| `tags: {key: value}` | added to every asset the source finds (and matched by `applications:` selectors and `cmdb.tag_keys`) |
| `pci_scope: true` / `false` | every asset is in, or reviewed and out of, PCI DSS scope ([PCI-SCOPE.md](PCI-SCOPE.md)) |
| `pci_scope_endpoints: [patterns]` | assets whose location or name matches a pattern are in PCI DSS scope; on `tls` and `network` that is the endpoint and its certificates |

## `pkcs11` — HSMs

Thales Luna, Entrust nShield, AWS CloudHSM (client SDK), Utimaco, Securosys, YubiHSM,
SoftHSM ... anything with a PKCS#11 library.

```yaml
- name: luna-payments
  type: pkcs11
  module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
  token_label: payments-partition   # or: slot: 0
  pin_env: LUNA_PIN_PAYMENTS        # or pin_file: /run/secrets/pin
  hardware_backed: true             # default true
  fips_validated: true              # optional, adds certificationLevel to the CBOM
  tags: {site: phx-dc1}
  pci_scope: true                   # any source: its assets protect PAN (docs/PCI-SCOPE.md)
```

| Vendor | `module` (typical) |
|---|---|
| Thales Luna | `/usr/safenet/lunaclient/lib/libCryptoki2_64.so` |
| Entrust nShield | `/opt/nfast/toolkits/pkcs11/libcknfast.so` |
| AWS CloudHSM | `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so` |
| Utimaco | `/opt/utimaco/lib/libcs_pkcs11_R3.so` |
| SoftHSM | `/usr/lib/softhsm/libsofthsm2.so` |

**Where to run it:** PKCS#11 is an in-process API, so keycensus must run on a host with the vendor
client installed and registered with the HSM — usually the same box that runs your application, or
a dedicated "crypto ops" host. Needs a Crypto User (read) role, not a Crypto Officer.

**What it reads:** `C_FindObjects` for secret/private/public keys and `C_GetAttributeValue` for
label, id, key type, size/modulus/curve, usage flags, extractable/sensitive, start/end dates.
It never calls `C_GetAttributeValue(CKA_VALUE)`, wrap, or export.

**Where each key came from:** `extra.generated_on_token` (`CKA_LOCAL`: generated on the token, not
imported), `extra.never_extractable` and `extra.always_sensitive`. A key with all three true was made
inside the HSM and has never left it, which is the evidence an auditor asks for.

**The token itself:** one more asset per token, kind `library` with `extra.hsm: true`, named for the
token label, model and firmware. It records the firmware and hardware versions (`C_GetTokenInfo`), the
PKCS#11 library and its version (`C_GetInfo`), and `extra.pqc_mechanisms`: which post-quantum mechanisms
the token offers, from `C_GetMechanismList` and the PKCS#11 3.2 values (ML-KEM, ML-DSA, SLH-DSA, and the
stateful hash-based signatures HSS and XMSS). `[]` means none, and the token gets
`hsm-no-pqc-mechanisms`: its RSA and EC keys cannot be replaced in place, so the upgrade has to be
planned with the vendor. If the module refuses the mechanism list, the field is `null` (unknown) and
there is no finding. The HTML report shows "PQC: ML-KEM, ML-DSA" or "PQC: none" for each token, and the
CBOM has it as a CycloneDX `device` whose version is the firmware.

ML-KEM, ML-DSA and SLH-DSA keys on the token are read too: ML-KEM-512/768/1024 and ML-DSA-44/65/87 from
`CKA_PARAMETER_SET`.

**Caveat:** PKCS#11 has no mandatory creation date. Unless your HSM sets `CKA_START_DATE`,
keys come back with `created: null` and a `no-creation-date` info finding. That is a real
inventory gap and worth fixing at the source (Luna: `partition showinfo`, nShield: `nfkminfo`
have dates the collector could be taught to merge — PRs welcome).

Requires `pip install "keycensus[pkcs11]"`.

## `vault` — HashiCorp Vault

Transit keys and PKI-issued certificates.

```yaml
- name: vault-prod
  type: vault
  url: https://vault.example.com:8200
  token_env: VAULT_TOKEN
  namespace: payments                 # Enterprise, optional
  transit_mounts: [transit]           # default: discover via sys/mounts
  pki_mounts: [pki_int]               # default: discover
  verify_tls: /config/corp-ca.pem     # true | false | CA path
  hardware_backed: false              # true if Transit uses Managed Keys / HSM seal
```

Token policy needed:

```hcl
path "sys/mounts"             { capabilities = ["read"] }
path "transit/keys"           { capabilities = ["list"] }
path "transit/keys/*"         { capabilities = ["read"] }
path "pki/certs"              { capabilities = ["list"] }
path "pki/cert/*"             { capabilities = ["read"] }
```

Reads: key type, every version's creation time (oldest = `created`, newest = `last_rotated`),
`auto_rotate_period` (→ `rotation_enabled`), `exportable`, supported operations.

## `aws-kms` — AWS KMS

```yaml
- name: aws-prod
  type: aws-kms
  region: us-east-1
  profile: prod                   # optional; default boto3 credential chain
  endpoint_url: http://kms:5000   # only for moto / LocalStack
  include_aws_managed: false      # aws/* keys
  include_pending_deletion: true
```

IAM: `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `kms:ListAliases`,
`kms:ListResourceTags`. Reads spec, usage, state, origin (→ `exportable` for EXTERNAL,
`hardware_backed` for CloudHSM key stores), creation date, rotation status, tags.
AWS-managed KMS is FIPS 140-3 L3 validated, so `fips_validated: true` is set automatically.

Requires `pip install "keycensus[aws]"`.

### Every account and region

```yaml
- name: aws-org
  type: aws-kms
  regions: all                      # or [us-east-1, eu-west-1]; "all" = every region enabled in the account
  organization: true                # every ACTIVE account in the AWS Organization
  member_role: KeycensusReadOnly    # assumed in each member account
  # accounts: [111111111111]        # only these
  # exclude_accounts: [222222222222]
  # external_id_env: KC_EXTERNAL_ID # if the member role requires sts:ExternalId
```

Run it from the management account or a delegated administrator. It calls `organizations:ListAccounts`,
then `sts:AssumeRole` into `arn:aws:iam::<account>:role/<member_role>` in each member account; its own
account is scanned with its own credentials. Deploy the member role everywhere with a CloudFormation
StackSet, granting only the KMS read actions above. `regions: all` uses `ec2:DescribeRegions` to list
the regions enabled in each account and falls back to botocore's KMS region list if that is denied.

Every asset gets `extra.account_id` and `extra.region`. An account whose role is missing, or a region
that is disabled, is logged and skipped; the source is marked failed only when every account and
region failed, so one forgotten account does not hide the other forty.

## `voltage` — OpenText Voltage SecureData

Voltage does not expose a public inventory API; feed keycensus an **export**.

```yaml
- name: voltage
  type: voltage
  file: /exports/voltage-keys.csv          # or url: https://...  (+ username / password_env)
  hardware_backed: true
  field_map:                               # rename your columns → ours
    name: KeyName
    identity: Identity
    district: District
    algorithm: Algorithm
    purpose: Usage
    created: CreatedDate
    rotated: LastRotation
    state: Status
    exportable: Exportable
```

Canonical fields: `key_id, name, identity, district, algorithm, purpose, created, rotated,
expires, state, exportable, auto_rotate, hsm_backed`. Algorithm strings such as
`FF1-AES-256`, `AES256`, `3DES`, `RSA-2048`, `SHA-256 HMAC` are normalised (FPE mode is kept
in `extra.fpe_mode`). States `active|enabled|current` → active; `retired|disabled|inactive|deprecated`
→ deactivated.

The demo's `mock-voltage/` serves this shape over HTTP and CSV.

## `azure-keyvault` — Azure Key Vault and Managed HSM

```yaml
- name: kv-payments
  type: azure-keyvault
  vault_url: https://payments-kv.vault.azure.net        # or https://<name>.managedhsm.azure.net
  auth: default                                         # DefaultAzureCredential: managed/workload identity, az login, SP env vars
  # auth: token + token_env: AZURE_TOKEN                # a raw bearer token (CI: az account get-access-token --resource https://vault.azure.net)
  include_certificates: true
  include_disabled: true

  # Consumers -- see "Azure RBAC consumers" below
  include_rbac: true
  subscription_id: 00000000-0000-0000-0000-000000000000   # or resource_id, to skip the lookup
  # arm_token_env: AZURE_ARM_TOKEN                        # only with auth: token
  resolve_principal_names: false
```

**Permissions:** `keys/list`, `keys/get`, `keys/getrotationpolicy`, `certificates/list`,
`certificates/get` (Key Vault "Reader"-style access policy or the *Key Vault Crypto User* + *Key Vault
Certificate User* RBAC roles); on Managed HSM the *Managed HSM Crypto Auditor* role. Requires
`pip install "keycensus[azure]"` for `auth: default`; `auth: token` needs nothing extra.

**What maps:** `kty` (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`, `oct`, `oct-HSM`) → algorithm and `hardware_backed`
(everything on a Managed HSM is hardware-backed and FIPS 140-3 L3); `crv` → curve; the RSA modulus length →
`key_size`; `key_ops` → purposes; `attributes.exp/nbf/enabled/created/exportable/recoveryLevel`; the rotation
policy (`lifetimeActions` with a `Rotate` action) → `rotation_enabled`. Certificates are parsed from `cer`
(the public part) and carry the issuer provider and the backing key's `kty`. Asset ids are version-less, so a
rotation shows up as `last_rotated` changing in diff mode rather than as a new asset.

### Every subscription

```yaml
- name: azure-all
  type: azure-keyvault
  discover: true                      # instead of vault_url
  # subscriptions: [00000000-...]     # only these; default: every Enabled subscription you can see
  # exclude_vaults: [sandbox-kv]
  # vault_dns_suffix: vault.azure.net             # sovereign clouds: vault.usgovcloudapi.net, vault.azure.cn
  # managed_hsm_dns_suffix: managedhsm.azure.net
```

Lists subscriptions (`GET /subscriptions`), then every `Microsoft.KeyVault/vaults` and
`Microsoft.KeyVault/managedHSMs` resource in each, and scans each vault as if it had its own entry, with
its ARM id already known (so RBAC consumers need no extra lookup). The identity needs *Reader* on the
subscriptions, simplest at a management group, plus the data-plane roles above on each vault. Assets get
`extra.subscription_id`, `extra.resource_group` and `extra.vault`. A vault it cannot read is logged and
skipped; the source fails only if every vault fails. Use `auth: default`: `auth: token` carries one
data-plane token, and Key Vault and Managed HSM need different audiences.

### Azure RBAC consumers

`include_rbac` (default on) fills in `used_by` — who is authorised to *use* these keys. Azure has three
authorization models and the collector reads whichever the vault actually uses:

| Vault | Where the answer lives | Extra permission | Extra token |
|---|---|---|---|
| RBAC vault (`enableRbacAuthorization: true`) | ARM role assignments at the vault scope | `Microsoft.Authorization/roleAssignments/read` + `Microsoft.KeyVault/vaults/read` (built-in **Reader** covers both) | management plane |
| Access-policy vault (the older model) | `properties.accessPolicies` on the vault resource | `Microsoft.KeyVault/vaults/read` | management plane |
| Managed HSM | the HSM's own data plane, local RBAC | none beyond listing keys | none |

Two things to know before you turn it on:

- **The management plane is a different endpoint and a different token audience.** With
  `auth: default` the credential chain handles it. With `auth: token` you must supply
  `arm_token_env` as well — one bearer token is never valid for two audiences:
  ```bash
  export AZURE_TOKEN=$(az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv)
  export AZURE_ARM_TOKEN=$(az account get-access-token --resource https://management.azure.com --query accessToken -o tsv)
  ```
- **Azure authorizes at the vault scope, not per key.** So every asset in a vault carries the same
  `used_by` list. AWS grants and GCP IAM bindings are per key; pretending Azure is too would invent
  precision the platform does not have.

Roles that only *list* — *Key Vault Reader*, *Managed HSM Crypto Auditor* — are deliberately not
consumers: they can see that a key exists, not use it.

Principals come back as object ids (GUIDs); ARM does not resolve names. `resolve_principal_names: true`
looks them up in Microsoft Graph, which needs `Directory.Read.All` — a much larger permission than
reading an inventory, so it is off by default. GUIDs still link through an explicit
`{principal: "..."}` selector; automatic name matching needs the names.

A 403 anywhere in this path is logged and tolerated. No consumer information is worse than no inventory.

## `gcp-kms` — Google Cloud KMS

```yaml
- name: gcp-payments
  type: gcp-kms
  project: acme-payments-prod
  locations: [global, us-east1]        # default: every location in the project
  auth: default                        # Application Default Credentials (workload identity, SA JSON, gcloud)
  # auth: token + token_env: GCP_TOKEN # gcloud auth print-access-token
  include_destroyed: false
```

**Permissions:** `roles/cloudkms.viewer` on the project. Requires `pip install "keycensus[gcp]"` for
`auth: default`.

**What maps:** one asset per **CryptoKey**, described by its primary version: `algorithm`
(`GOOGLE_SYMMETRIC_ENCRYPTION`, `RSA_SIGN_PSS_3072_SHA256`, `EC_SIGN_P256_SHA256`, `HMAC_SHA256`,
`PQ_SIGN_ML_DSA_65` …) → algorithm/size/curve/hash; `protectionLevel` `HSM` → `hardware_backed` +
`fips_validated`, `EXTERNAL*` → `exportable` (the material lives outside Google); `rotationPeriod` →
`rotation_enabled` (symmetric keys only — GCP has no auto-rotation for asymmetric keys, so those are `null`);
`primary.createTime` → `last_rotated`; version counts and states, `nextRotationTime`, import jobs and the
external key URI go to `extra`. Keys whose versions are all destroyed are skipped unless `include_destroyed`.

### Every project

```yaml
- name: gcp-all
  type: gcp-kms
  discover: true                                 # instead of project
  # project_query: "parent:folders/123456789"    # Cloud Resource Manager search filter
  # projects: [acme-payments-prod, acme-core]    # or an explicit list
  # exclude_projects: [acme-sandbox]
```

Calls Cloud Resource Manager `projects:search` for every ACTIVE project the identity can see, narrowed by
`project_query` if set, and scans each. Grant `roles/browser` and `roles/cloudkms.viewer` at the
organization or folder. Projects where the Cloud KMS API was never enabled hold no keys and are skipped
quietly; any other failure is logged and skipped, and the source fails only if every project fails.
Assets get `extra.project`.

## `ciphertrust` — Thales CipherTrust Manager

Beyond PKCS#11: the CM key vault as CM itself sees it — every key, its state, usage mask and lifecycle
dates — over the REST API, without a KMIP/PKCS#11 client.

```yaml
- name: ctm-prod
  type: ciphertrust
  url: https://ctm.corp
  username: keycensus
  password_env: CTM_PASSWORD
  domain: payments                     # optional CM domain
  # jwt_env: CTM_JWT                   # or a pre-issued JWT / API token
  verify_tls: /etc/ssl/certs/corp-ca.pem
  hardware_backed: true                # the domain is HSM-anchored (Luna / nShield root of trust)
  include_public_keys: false
  include_destroyed: false
```

**Permissions:** a user in a group with read access to keys (the built-in *Key Users* / *Key Admins* or a
custom group with `ReadKey`). Only `GET /api/v1/vault/keys2` metadata is read; nothing is exported.

**What maps:** `algorithm` + `size` + `curveid` → algorithm/size/curve (AES, TDES → 3DES, RSA, EC with
prime256v1 / secp384r1 / brainpool / ed25519, HMAC-SHA*, ML-DSA/ML-KEM); `usageMask` bits → purposes;
`state` → `Pre-Active` / `Active` / `Deactivated` / `Compromised` / `Destroyed`; `createdAt`,
`deactivationDate` → created / expires; `unexportable` → `exportable`; `objectType` → key vs certificate;
`labels` → tags; `meta` → extra (a `rotation*` key there sets `rotation_enabled`).

## `keysafe5` — Entrust KeySafe 5 (nShield)

Beyond PKCS#11: the whole nShield estate from KeySafe 5's management API — every application key in the
Security World, how it is protected (module / softcard / OCS card set), and which HSMs (ESNs) hold it.

```yaml
- name: nshield-estate
  type: keysafe5
  url: https://keysafe5.corp
  auth: bearer                         # OIDC / API token
  token_env: KS5_TOKEN
  # auth: basic + username + password_env
  verify_tls: /etc/ssl/certs/corp-ca.pem
  keys_path: /km/v1/keys               # default; /mgmt/v1/keys is tried on 404
  hsms_path: /mgmt/v1/hsms             # optional HSM inventory (model, firmware) merged into extra
  field_map: {}                        # rename fields if your KeySafe 5 version differs
```

**What maps:** nShield key types (`RSAPrivate`, `ECDSAPrivate`, `ECDHPublic`, `Rijndael` = AES, `DES3`,
`HMACSHA256`, `Ed25519`, `MLDSA65`, `Wrapped` …) → algorithm/size/curve/key type; `protection` and the
cardset / softcard name → `extra.protection` / `extra.protector`; `hsmESNs` → `extra.hsm_esns` (+ model and
firmware when `hsms_path` answers). Every Security World key is `hardware_backed` and `fips_validated`
by default (nShield modules are FIPS 140-3 validated) — set the options to false for softcard keys if your
auditor disagrees.

**Honesty:** the collector was written from the KeySafe 5 REST API reference and tested against a mock. Field
names are matched tolerantly (see the module docstring for the accepted names) and `field_map` covers the
rest; a redacted real `GET keys` response in an issue is the fastest way to make the defaults right.

## `atalla`: Utimaco Atalla payment HSMs

An Atalla keeps one key inside, the MFK. Every working key (PIN, MAC, card verification, KEK) is stored
outside, in the application's key database, as an AKB encrypted under the MFK. The collector reads both.

```yaml
- name: atalla-auth-prod
  type: atalla
  hsms:                                  # one fleet: units that must hold the same MFK
    - {name: phx-hsm-01, host: 10.20.0.11}
    - {name: phx-hsm-02, host: 10.20.0.12}
    - {name: dal-hsm-01, host: 10.30.0.11, port: 7000}
  tls: true
  ca_file: /etc/keycensus/atalla-ca.pem
  # client_cert: /etc/keycensus/atalla-client.pem
  # client_key: /etc/keycensus/atalla-client.key
  expect_mfk_check: 08D7B4               # from the MFK ceremony record
  mfk_algorithm: 3DES                    # or AES-256
  key_inventory: /secure/atalla-keys.yml # optional: name, akb, check_digits (+ owner, partner, algorithm)
  reconcile: true                        # check every AKB on every unit with 7E
```

**On each unit**, over one short host-port connection: `9A ID` (product, software, serial), `9A KEY` (MFK
and pending MFK check digits) and `9A CRYPTO` (self test). Each MFK is a key asset (hardware-backed, never
exportable, algorithm from `mfk_algorithm`), a loaded pending MFK another one in pre-activation, and with
TLS the host port's server certificate is reported too. A unit that does not answer is a coverage gap,
not a failure of the whole fleet.

**From the key inventory**, each AKB is a key asset with its usage from the AKB header, its recorded
check digits, owner and partner. With `reconcile: true` each AKB is checked on each unit with `7E`
(the HSM opens it internally and returns only check digits): ok, mismatch or rejected per unit. The
inventory file is the atalla-hsm-toolkit's format. keycensus keeps no AKB in its outputs, only the header.

**Findings:** `hsm-mfk-mismatch` (critical: a unit whose MFK is not the one most of its fleet holds, every
unit when there is no majority, or an MFK that is not the ceremony record's), `hsm-pending-mfk`, `hsm-self-test-failed` and `working-key-not-reconciled`.
3DES MFKs and working keys are graded like any other 3DES key; tune it in a policy pack if your payment
keys are governed by PCI PIN rather than NIST SP 800-131A.

**Commands:** only `9A` and `7E`, all read-only. The host port has no login, so the security policy
loaded from the SCA must allow them; see [deploy/atalla/README.md](../deploy/atalla/README.md).

**Honesty:** the framing is Utimaco's. The `9A` reply layouts and the AKB header positions are the
atalla-hsm-toolkit's reading of public material. CI runs this collector against that toolkit's mock HSM
(a fleet of three, a unit on the wrong MFK, a pending MFK), not a real unit. Only the header's first two
characters (version, usage) are interpreted. When a working key's algorithm is not in the inventory or
`working_key_algorithm`, it is assumed to be double-length 3DES, and `extra.algorithm_source` says so.

## `f5-bigip`: F5 BIG-IP load balancers

Every certificate and key on the BIG-IP, in every partition, and which virtual servers serve each one,
read over iControl REST with GET requests only.

```yaml
- name: lb-dc1
  type: f5-bigip
  url: https://bigip-dc1.example.com     # the management address
  username: keycensus                    # Auditor role, all partitions (deploy/f5/README.md)
  password_env: F5_PASSWORD
  verify_tls: /etc/ssl/certs/corp-ca.pem
  # login_provider: tmos                 # or your remote auth provider's name
  # auth: basic                          # default: token (POST /mgmt/shared/authn/login)
  include_bundles: false                 # ca-bundle.crt and other CA bundles are trust stores
```

**What maps:** `sys/file/ssl-cert` gives each certificate's subject, issuer, expiry, key type and size,
curve, serial, SANs and SHA-256 fingerprint. The fingerprint is the certificate's, so the same certificate
on the BIG-IP, on its virtual server's address (seen by `tls`) and in a file is one identity.
`sys/file/ssl-key` gives each key's type, size and curve, and `securityType`: `normal` is a file on the
appliance (software, no passphrase), `password` a passphrase-protected file, `fips` and `netHSM` keys
held in an HSM, recorded as `hardware_backed`. The client SSL and server SSL profiles say which
certificate and key each profile uses (`certKeyChain`), and the virtual servers say which profiles they
attach: each certificate and key gets a `used_by` entry of type `virtual-server` per virtual server, with
the profile and the destination address, and `extra.virtual_servers`. `sys/version` gives the TMOS version
and build (`extra.bigip_version`), named as a CPE 2.3 name for the appliance
(`cpe:2.3:a:f5:big-ip_local_traffic_manager:17.1.1.3:...`, [CBOM.md](CBOM.md#cpe-names)); without it only
the version is missing.

**What it does not do:** it never reads key material. It does not grade the profile's cipher string;
point the `tls` collector at the virtual servers for what clients actually get.

**Honesty:** field names are from F5's iControl REST reference and tested against responses in that
shape, not yet against a live BIG-IP. A redacted `GET /mgmt/tm/sys/file/ssl-cert` from a real appliance
in an issue is the fastest way to confirm them.

## `netscaler`: NetScaler (Citrix ADC)

Every certificate-key pair on the appliance and the SSL virtual servers bound to each, over NITRO with GET
requests only.

```yaml
- name: adc-dc1
  type: netscaler
  url: https://adc-dc1.example.com       # the NSIP
  username: keycensus                    # read-only command policy (deploy/netscaler/README.md)
  password_env: NETSCALER_PASSWORD
  verify_tls: /etc/ssl/certs/corp-ca.pem
  read_certificates: false               # true: also download each certificate file
```

**What maps:** each `sslcertkey` pair becomes a certificate (subject, issuer, serial, validity,
signature algorithm, public key type and size, status, and `certificatetype`, where ROOT_CERT and
INTM_CERT mark CA certificates) and, when it has one, a private key. A key in the appliance's FIPS HSM
(`fipskey`) or an external HSM (`hsmkey`) is `hardware_backed`; `password` marks an encrypted key file.
`sslcertkey_sslvserver_binding` fills `used_by` with the SSL virtual servers. `nsversion` gives the firmware
release and build (`extra.netscaler_version`), named as a CPE 2.3 name for the appliance
(`cpe:2.3:a:citrix:netscaler_application_delivery_controller:14.1-29.72:...`); without it only the version
is missing.

With `read_certificates: true` the collector also downloads each certificate file (`systemfile`), so the
certificate is parsed in full: fingerprint, SANs, key identifiers and the public key. The pair's private
key has the same public key, so a key that is also on another appliance or in a file on a server is found
by `private-key-copied`. The read-only command policy does not allow `show system file`; the deploy note
has the one-line policy that adds it.

**Limits:** admin partitions other than the default are not read yet. Field names are from the NITRO
reference and tested against responses in that shape, not yet against a live appliance.

## `adcs` — Microsoft Active Directory Certificate Services

AD CS keeps its inventory in two places, and the collector reads either or both.

**Active Directory, over LDAP.** The forest's configuration partition holds the Public Key
Services container: every enterprise CA's certificate (`Enrollment Services`), the trusted roots
(`Certification Authorities`), the `NTAuthCertificates` store, the `AIA` store, and every
certificate template with its key-size, validity and private-key settings. Any authenticated
domain account can read it. Nothing on the CA servers is touched.

**The CA database, from an export.** The certificates a CA has issued live in its own database.
The only remote interface to it is DCOM (ICertView), which does not work from Linux, so the CA
exports it with `certutil` and keycensus reads the CSV, the same pattern as the `voltage` collector.

```yaml
- name: corp-pki
  type: adcs

  # Active Directory
  ldap_url: ldaps://dc01.corp.example.com        # ldaps://, or ldap:// with start_tls: true
  auth: simple                                   # simple | kerberos
  username: svc-keycensus@corp.example.com       # UPN or bind DN
  password_env: ADCS_LDAP_PASSWORD               # or password_file
  verify_tls: /config/corp-root-ca.pem           # true | false | CA bundle path
  # config_dn: CN=Configuration,DC=corp,DC=example,DC=com   # default: read from the rootDSE
  include_templates: true

  # CA database exports, one per CA
  exports:
    - /exports/corp-issuing-ca1.csv              # CA name defaults to the file name
    - {file: /exports/ca2.csv, ca: CORP-ISSUING-CA2}
  include_expired: false
  include_revoked: false
  # field_map: {certificate: "Binary Certificate"}   # only if your header is not recognised
  ca_hardware_backed: true                       # optional, see below
```

Run on each CA to produce the export (read-only; needs *Read* on the CA, which CA administrators
and local administrators have):

```bat
certutil -view -restrict "Disposition=20" ^
  -out "RequestID,RequesterName,CertificateTemplate,SerialNumber,NotAfter,RawCertificate" ^
  csv > corp-issuing-ca1.csv
```

To include revoked certificates, use `-restrict "Disposition>=20,Disposition<=21"`, add
`Disposition,RevokedWhen` to `-out`, and set `include_revoked: true`. Schedule it with Task
Scheduler and copy the file to wherever keycensus runs.

**Permissions.** LDAP: any domain user; give keycensus its own account with no other rights.
Simple binds are refused over plain `ldap://` because the password would cross the network in
clear text; use `ldaps://`, `start_tls: true`, or `auth: kerberos` (run `kinit` first and install
`keycensus[adcs-kerberos]`). The export: CA *Read*, on the CA, by whoever runs `certutil`.

**What maps to what.**

* CA certificates from LDAP become `certificate` assets. The same certificate usually appears in
  several stores (a root is in `Certification Authorities` and `AIA`, an issuing CA in
  `Enrollment Services` and `NTAuthCertificates`); it is one asset with `extra.stores` listing
  all of them. An enterprise CA's asset is named after the CA and carries `extra.ca_host` and
  `extra.templates`.
* `extra.templates` has one entry per template the CA publishes: `key_algorithm` (RSA, or EC
  from a v3+ template's CNG settings), `min_key_size` (`msPKI-Minimal-Key-Size`), `validity_days`
  (`pKIExpirationPeriod`), `hash_algorithm`, `exportable_key` (`CT_FLAG_EXPORTABLE_KEY`),
  `key_archival`, `enrollee_supplies_subject`, EKUs and the template OID.
* Issued certificates from an export become `certificate` assets. Everything cryptographic
  (algorithm, size, expiry, signature hash) comes from the certificate itself, never from the
  other columns. `extra` keeps `ca`, `request_id`, `requester`, `template` and `revoked`.
  When LDAP is configured too, template OIDs in the export are resolved to template names.
* The requester (the account that enrolled and holds the private key) goes into `used_by` with
  `via: enrollment`, so `principal:` selectors in `applications:` can match `CORP\web01$`.
* Revoked certificates (with `include_revoked`) get state `deactivated`.

**Findings this source adds.** Issued and CA certificates go through the same rules as any other
certificate (`weak-key-size`, `deprecated-signature-hash`, expiry, `quantum-vulnerable`). One rule
is specific to AD CS: `adcs-template-weak-key-size` fires on a CA that publishes a template whose
minimum key size is below the strong-cryptography floor, because that CA will keep issuing weak
certificates until the template changes. CA certificates are exempt from `cert-long-validity`,
since a CA is meant to outlive what it issues.

**What it does not read.**

* The CA's own configuration in the registry (CA signing hash, CSP/KSP, whether the CA key is
  in an HSM). LDAP cannot see it, so `hardware_backed` is unknown unless you set
  `ca_hardware_backed`. If the CA keys are in a Luna or nShield, the `pkcs11` collector on the
  CA's HSM partition gives you the key side.
* Archived private keys. The export command above does not ask for them and the collector would
  ignore them.
* Certificates published to user or computer objects (`userCertificate`), and certificates in
  endpoint certificate stores. Use the `pem` and `tls` collectors for what is deployed.
* AD CS attack paths (the "ESC" family: enrollment rights, `EDITF_ATTRIBUTESUBJECTALTNAME2`,
  web enrollment relays, ACLs on templates). The template flags above are recorded because they
  are crypto settings, but deciding exploitability needs enrollment ACLs and CA flags keycensus
  does not read. Use a tool built for it, such as Locksmith, PSPKIAudit or Certipy.

**Honesty.** The LDAP side is tested against ldap3's in-memory directory with the real attribute
names and encodings (`cACertificate`, `pKIExpirationPeriod`, `msPKI-*`); the export side against
CSVs shaped like `certutil -view ... csv` output (UTF-16, PEM in quoted cells, `EMPTY` for nulls,
English display-name headers). Neither has run against a live forest or CA yet. Headers are
localised on non-English Windows; schema names and English display names are recognised, and
`field_map` covers the rest. A redacted export header from a real CA in an issue is the fastest
way to widen the defaults.

Requires `pip install "keycensus[adcs]"` (ldap3) for the LDAP side. Exports need no extra.

## `files` (or `pem`) — certificates, keys, keystores, SSH keys, WireGuard and OpenVPN tunnels on disk

```yaml
- name: app-certs
  type: files                      # `pem` is the same collector
  paths: [/etc/ssl/app, /opt/kafka/config, /etc/ssh, /home]
  recursive: true
  # skip_missing: true             # a path that is not there is left out, not reported as a gap
  # patterns: [...]                # default: PEM/DER extensions, *.p8 *.pk8, *.p12 *.pfx *.jks *.jceks *.keystore
  #                                # *.truststore, id_*, *-cert.pub, authorized_keys, known_hosts, ssh_host_*_key,
  #                                # wg*.conf, wireguard/*.conf, *.ovpn, openvpn/*.conf,
  #                                # openvpn/*/*.conf, *.asc, *.gpg, *.pgp, *.kbx,
  #                                # pubring.*, secring.*, trustedkeys.*
  keystore_passwords:              # tried on PKCS#12, JKS/JCEKS and encrypted PEM keys, then the well-known ones
    - password_env: KAFKA_KEYSTORE_PASSWORD
    - password_vault: secret/data/keystores#payments
  max_file_bytes: 10000000
```

| Format | What is read | Needs the password? |
|---|---|---|
| PEM, DER | Certificates (expiry, signature hash, SANs, CA flag), private keys, public keys. Encrypted PEM keys are opened with the configured passwords, else reported with the algorithm from the PEM label | Only for encrypted keys |
| PKCS#12 (.p12, .pfx) | The protection (cipher, MAC, iterations) without a password; the key and certificates with one | For the contents |
| JKS, JCEKS | Every entry: private keys with their certificate chains (stored unencrypted), trusted certificates, JCEKS secret keys (algorithm hidden), entry dates, key protection algorithm | No. The password is only used to check the integrity digest |
| OpenSSH private key | Algorithm, size, cipher and bcrypt rounds, whether a passphrase protects it | No |
| `*.pub`, `authorized_keys`, `known_hosts` | Every key, with options, host patterns (hashed ones as `(hashed)`) and `@cert-authority` markers | No |
| OpenSSH certificates (`*-cert.pub`) | Principals, user or host, validity, the signing CA's fingerprint | No |
| Hybrid post-quantum SSH keys and certificates (`ssh-mldsa44-ed25519`) | All of the above, as `ML-DSA` 44 with `extra.composite: Ed25519` | No |
| OpenPGP (`*.asc`, `*.gpg`, `*.pgp`, `pubring.gpg`, `secring.gpg`, `pubring.kbx`) | Each primary key and subkey: algorithm, size or curve (the post-quantum composites included), fingerprint, user IDs, usage flags (certify, sign, encrypt, authenticate), expiry and revocation from the key's own signatures. An exported secret key shows only whether a passphrase protects it; its key material is not read | No |
| WireGuard (`wg0.conf`, `/etc/wireguard/*.conf`) | The tunnel and each peer (public key, endpoint, allowed IPs, whether it has a preshared key), and the interface's private key | No |
| OpenVPN (`*.ovpn`, `/etc/openvpn/*.conf`, `/etc/openvpn/server/*.conf`, `ta.key`) | The tunnel's settings (data channel ciphers, `auth`, `tls-version-min`, `tls-groups`, compression, control channel protection), the certificates and key written inline, and each static key (`tls-auth`, `tls-crypt`, `tls-crypt-v2`, `secret`) | No |

Private keys become `key` assets marked `exportable: true`, `hardware_backed: false`, `created: null`:
a private key in a file with no register entry is what an inventory should surface. JKS records when each
entry was added, so those keys have a creation date. SSH keys carry `extra.ssh_role` (`host-key`,
`user-key`, `authorized-key`, `known-host`) and `extra.ssh_fingerprint` in `ssh-keygen -l` form; FIDO keys
(`sk-*`) are `hardware_backed: true`.

Hybrid post-quantum keys (`ssh-mldsa44-ed25519`, OpenSSH 10.6 and later: an ML-DSA-44 and an Ed25519 public
key in one composite key) are read from private key files, `.pub`, `authorized_keys`, `known_hosts` and
certificates. They are `ML-DSA` with `key_size` 44 and `extra.composite: "Ed25519"`, shown as
`ML-DSA-44+Ed25519`, and graded `hybrid`, not quantum-vulnerable: a signature needs both halves. Their
`public_key_sha256` is the SHA-256 of the SSH public key blob, so a key file, its `.pub`, its certificate and
its `known_hosts` lines are one key. A key in the experimental `ssh-mldsa44-ed25519@openssh.com` format of
OpenSSH 10.4 and 10.5 has `extra.ssh_experimental_format: true` and gets `ssh-experimental-pq-key`
(medium): OpenSSH 10.6 and later, and GitLab, reject it. `id_mldsa44_ed25519` is in the default patterns.

For each private key file the collector also records who can reach it: `extra.file_mode` (`"0600"`),
`extra.readable_by_others` (the file is o+r and every directory above it lets every account through; POSIX
bits only, not ACLs, and not recorded on Windows), `extra.under_home`, `extra.git_worktree` and
`extra.in_clear` (no passphrase or encryption). `private-key-world-readable` (high) and
`private-key-no-passphrase` (medium) read them; see [POLICY.md](POLICY.md).

`keystore-weak-protection` (medium) fires for a keystore that is JKS or JCEKS (proprietary, SHA-1 based key
protection), legacy PKCS#12 (RC2-40, 3DES, SHA-1 MAC), opens with an empty password, or opens with a
well-known one (`changeit`, `changeme`, `password`, `secret`, `123456`). A PKCS#12 file whose password is
not configured is still reported, as a locked keystore, with its protection. Key material is never stored.

### WireGuard

WireGuard has no negotiation: every tunnel uses Curve25519 for the handshake (the Noise IK pattern) and
ChaCha20-Poly1305 for traffic, so there is nothing to probe and the configuration files say everything. The
files wg-quick and `wg setconf` read (`wg0.conf` and other `wg*.conf` files, and any `.conf` in a directory
named `wireguard`) give:

* one `protocol` asset per file, `protocol: WireGuard`, `key_exchange: x25519`, with `extra.wireguard`: the
  interface name, its public key (derived from the private key), `listen_port`, `addresses`, `peers`,
  `peers_with_preshared_key` and `peer_list` (each peer's public key, endpoint, allowed IPs, keepalive and
  whether it has a preshared key);
* one `key` asset for the interface's private key (X25519), which these files hold in the clear, so
  `private-key-world-readable` and `private-key-no-passphrase` apply as for any key file.

Every tunnel gets `quantum-vulnerable-key-exchange` (medium): WireGuard has no post-quantum handshake. A
`PresharedKey` on a peer is mixed into the handshake as a symmetric layer, so recorded traffic stays
protected as long as the preshared key does; the remediation says whether every peer has one and, if not,
how to add them (`wg genpsk`, or Rosenpass to rotate them). Neither the private key nor any preshared key
is kept. The same files are found in Kubernetes secrets and in repositories by the `kubernetes` and `code`
sources.

### OpenVPN

OpenVPN wraps its TLS handshake in its own packets, on UDP and TCP alike, so the `tls` source cannot probe
it; the configuration says what it uses. Client profiles (`*.ovpn`) and server and client configurations
(any `.conf` in a directory named `openvpn`, or one level below it, such as `/etc/openvpn/server/`) give:

* one `protocol` asset per file, `protocol: OpenVPN`, named after the file and its role (`OpenVPN alice
  (client)`), with `extra.openvpn`: `role`, `remotes`, `proto`, `data_ciphers` and `cipher`, `auth`,
  `tls_version_min`, `tls_groups`, `dh`, `control_channel` (`tls-auth`, `tls-crypt` or `tls-crypt-v2`),
  `compression`, `static_key_mode`, the files the configuration names (`files`), and `weak_settings`.
  `key_exchange` is the first group in `tls-groups` (or `ecdh-curve`). Without `tls-groups` OpenVPN takes
  its TLS library's defaults, which offer X25519MLKEM768 from OpenSSL 3.5, so `key_exchange` is left empty,
  `extra.note` says so, and `extra.key_exchange_library_default: true` keeps the file out of the count of
  endpoints that could not be probed;
* the certificates and the private key written inline in `<ca>`, `<cert>`, `<key>` and `<extra-certs>`,
  as for any PEM file. The key is in the clear, so `private-key-world-readable` and
  `private-key-no-passphrase` apply; like a WireGuard key it gets only these file checks;
* one `key` asset (`secret-key`) per static key, inline or in a key file such as `ta.key`: `tls-auth`
  keys are HMAC keys, `tls-crypt`, `tls-crypt-v2` and `secret` keys AES. `extra.use` says what the key
  protects and `extra.static_key_sha256` is a digest of it, so the same `tls-crypt` key handed to many
  clients shows up as one value. The key itself is never kept.

A configuration with `tls-groups` that lists only classical groups gets `quantum-vulnerable-key-exchange`
(medium), with the setting to change: X25519MLKEM768 first in `tls-groups`, on OpenVPN 2.6 or later built
with OpenSSL 3.5+. `openvpn-weak-setting` (high) lists 64-bit or broken data channel ciphers (BF-CBC,
DES, RC2, CAST5, `none`), `auth MD5`, `tls-version-min` 1.0 or 1.1, compression (VORACLE) and static-key
mode, which has no forward secrecy and is removed in OpenVPN 2.7. Files the configuration names by path
(`ca ca.crt`, `tls-crypt-v2 v2server.key`) are read where they are, like any key or certificate file.
Tested on profiles, server configurations and keys made by OpenVPN 2.6.19 (`openvpn --genkey secret`,
`tls-crypt-v2-server`, `tls-crypt-v2-client`), the same files that then connected client and server.

## `tls` — live endpoints

```yaml
- name: edges
  type: tls
  endpoints:
    - api.example.com:443
    - 10.0.0.5:8443
    - ldap://dc01.corp.example.com       # LDAP StartTLS, port 389 unless given
    - ldaps://dc01.corp.example.com      # LDAP over TLS, port 636 unless given
  timeout: 5
  probe_legacy: true      # also attempt TLS 1.0 / 1.1 handshakes
  probe_pqc: true         # TLS 1.3 key exchange group: classical, hybrid or ML-KEM
  probe_quic: false       # also the key exchange HTTP/3 gets over QUIC, on the same UDP port (or a port: 443)
  probe_http: false       # also one HEAD / per endpoint, to read the Server header for the CPE name
```

One `protocol` asset per endpoint (negotiated version, cipher suite, legacy versions the server
*also* accepts, key exchange group) plus one `certificate` asset for the leaf and, on Python 3.13 and later, one
for each CA certificate the server sends (`served_chain_of` names the leaf, `chain_position` its place).
Those intermediates are what the `chrome-p256-ca` rule checks ([CHROME-P256.md](CHROME-P256.md)). Verification is disabled
on purpose — we inventory, we don't trust. `probe_legacy` needs an OpenSSL that can still speak TLS 1.0
(`@SECLEVEL=0`). keycensus first checks whether the local OpenSSL will send a TLS 1.0 or 1.1 hello at
all; if it will not, those versions go in `extra.versions_not_tested` with a `tls-versions-not-tested`
info finding, never in the accepted list and never counted as refused.

With `probe_http`, keycensus sends one `HEAD /` over a second TLS connection and keeps the `Server` header
in `extra.http_server`; a recognised product (nginx, Apache httpd, IIS, OpenResty, Caddy, Envoy, Jetty
and others) gets a CPE 2.3 name in `extra.cpe` ([CBOM.md](CBOM.md#cpe-names)). It is off by default because
it is the one request in the source that reaches the application behind the TLS port.

An endpoint that answers with TLS 1.2 gets `tls13-not-offered` (info): hybrid ML-KEM key exchange exists only
in TLS 1.3. If the scanning host's OpenSSL cannot offer TLS 1.3, `extra.client_offered_tls13` is `false` and
the finding is not raised, since the answer says nothing about the server.

For `ldap://` endpoints every connection first sends the LDAP StartTLS extended request (RFC 4511, OID
1.3.6.1.4.1.1466.20037), before any bind and with no credentials, then runs the same handshake, legacy and
key exchange probes over the upgraded connection. The asset is still `protocol: TLS`, with
`extra.starttls: ldap`. Tested against OpenLDAP `slapd`.

### Key exchange: classical, hybrid or ML-KEM

Python's `ssl` module cannot report the negotiated TLS group on most installed OpenSSL versions, and
cannot offer ML-KEM before OpenSSL 3.5. So for TLS 1.3 endpoints keycensus sends its own ClientHello and
reads the server's first reply, which in TLS 1.3 is unencrypted and names the chosen group. It never
finishes the handshake. The ML-KEM keys it offers are well-formed but random, so no keys are shared and
nothing is decrypted. Two probes:

* **preference**: offers what browsers offer (X25519MLKEM768, then X25519, P-256, P-384). The group the
  server picks becomes `key_exchange` on the asset: what real clients get today.
* **support**: offers only post-quantum groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
  MLKEM512/768/1024, and the obsolete X25519Kyber768Draft00), removing each one the server picks, until
  it refuses. The list goes to `extra.key_exchange.pq_supported`.

| `key_exchange` | Class | Finding |
|---|---|---|
| x25519, secp256r1, secp384r1, ffdhe… | `quantum-vulnerable` | `quantum-vulnerable-key-exchange` (medium). If `pq_supported` is not empty, the remediation says so: the fix is the server's preference order, not an upgrade |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | `hybrid` | `hybrid-key-exchange` (info): allowed by NIST IR 8547, but temporary |
| X25519Kyber768Draft00 | `hybrid` | `hybrid-key-exchange`, noting the post-quantum half is pre-FIPS 203 Kyber |
| MLKEM512, MLKEM768, MLKEM1024 | `quantum-safe` | none |

TLS 1.2-only endpoints are not probed (TLS 1.2 has no hybrid groups); `key_exchange` stays empty. An
endpoint that moves from hybrid back to classical between scans raises the `pq-key-exchange-lost` change,
which pages by default. Tested against OpenSSL 3.5 (Node 22) and Go 1.24 TLS servers. A TLS-intercepting
proxy between keycensus and the endpoint answers for it, so scan from inside the network you are measuring.

### HTTP/3 and QUIC

HTTP/3 runs TLS 1.3 inside QUIC, over UDP, and often in a different stack from TLS on TCP: nginx's QUIC
module, quic-go in Caddy, a CDN's QUIC edge. Its key exchange can differ from what the TCP probe reads, and
browsers switch to HTTP/3 as soon as a site advertises it, so for many sites most traffic takes that path.
With `probe_quic: true`, each endpoint is also probed over QUIC version 1 on the same UDP port (give a port
instead, `probe_quic: 443`, when TCP and UDP differ). StartTLS endpoints are skipped.

QUIC encrypts its first packets, but with keys derived from a connection ID the client picks (RFC 9001), so
keycensus sends the same browser-like ClientHello as the preference probe, with the `h3` ALPN and QUIC
transport parameters, in Initial packets, decrypts the server's Initial packets and reads the group and
cipher suite from the ServerHello. It follows one Retry (address validation), then sends CONNECTION_CLOSE.
No handshake is completed and no HTTP request is sent.

An endpoint that answers gets a second `protocol` asset, `protocol: QUIC`, named `host:port/udp`, with the
group in `key_exchange`, the cipher suite, and `extra.quic` (QUIC version, whether the server sent a Retry)
and `extra.tcp_key_exchange`, the group TLS on TCP negotiated. The key exchange rules apply to it as to TLS,
and `quic-key-exchange-differs` (medium) fires when one path is post-quantum (hybrid or ML-KEM) and the
other is classical. The usual case is a migrated TLS configuration with HTTP/3 left on a classical group.
An endpoint with no QUIC answer gets no asset; the TCP asset records `extra.quic.outcome: no-answer`, and a
refusal (for example no common ALPN) is kept as `closed` with the reason. UDP cannot tell a filtered port
from a closed one, so `no-answer` does not prove HTTP/3 is off.

## `ssh` — SSH servers

```yaml
- name: bastions
  type: ssh
  endpoints: ["bastion.example.com", "10.0.0.7:2222"]   # port defaults to 22
  timeout: 5
```

An SSH server sends its banner and its list of algorithms (KEXINIT) in the clear before any login. The
collector reads exactly that and disconnects: no authentication, no key exchange. One `protocol` asset
per endpoint, with `extra.ssh` holding the offered key exchange, host key, cipher and MAC algorithms.
`key_exchange` is what a current OpenSSH client would negotiate (the first algorithm in OpenSSH 10's
default order that the server offers), so a server offering `mlkem768x25519-sha256` (OpenSSH 9.9+) or
`sntrup761x25519-sha512` (OpenSSH 9.0+) is `hybrid`; NTRU Prime is noted as not a NIST algorithm.

Findings: `quantum-vulnerable-key-exchange` / `hybrid-key-exchange` as for TLS, and `ssh-weak-algorithm`
(high) when the server offers SHA-1 key exchange or `ssh-rsa` signatures, DSA, CBC/RC4/3DES/Blowfish
ciphers, or MD5 / truncated SHA-1 MACs. The host key itself is not read (that needs a completed key
exchange), only the host key algorithms offered. The banner names the server software, and often the
distribution that built it: a recognised one (OpenSSH, Dropbear, libssh, Cisco IOS, RouterOS and others) gets
CPE 2.3 names in `extra.cpe` ([CBOM.md](CBOM.md#cpe-names)). `extra.host_key.pq_offered` lists the hybrid post-quantum
ones (`ssh-mldsa44-ed25519`, OpenSSH 10.6+); a server with none gets `quantum-vulnerable-host-key` (low),
and one that offers only the experimental `ssh-mldsa44-ed25519@openssh.com` of OpenSSH 10.4 and 10.5 also
gets `ssh-experimental-pq-key` (medium), since current clients will not use it. Tested against sshd from
OpenSSH 10.6p1.

## `ike` — IPsec / IKEv2 VPN gateways

```yaml
- name: vpn
  type: ike
  endpoints: ["vpn.example.com", "203.0.113.10:4500"]   # UDP; the port defaults to 500
  timeout: 5
  probe_weak: true          # four more requests: weak DH groups (two), weak ciphers, weak hashes
```

One `protocol` asset per gateway (`protocol: IKEv2`, location `host:port/udp`), read from its answers to
IKE_SA_INIT, the first IKEv2 exchange, which is sent in the clear before any authentication:

* `key_exchange` is the Diffie-Hellman group it picks from a modern offer (X25519, P-384, P-256, MODP 3072 or
  2048, P-521), or the group and the ML-KEM parameter set (`curve25519+ml-kem-768`) when it also picks ML-KEM
  as an additional key exchange (RFC 9370, ML-KEM transform IDs 35 to 37). The second makes the IKE SA a
  hybrid and gets `hybrid-key-exchange` (info); a group alone gets `quantum-vulnerable-key-exchange`
  (medium), with the strongSwan setting to fix it as an example.
* `cipher_suites` lists the encryption, PRF and integrity it picks; `extra.ike` has the full answer
  (fragmentation and IKE_INTERMEDIATE support, the offers it refused and why).
* A gateway that does not agree to IKE_INTERMEDIATE (RFC 9242) or IKE fragmentation (RFC 7383) gets
  `ike-pq-extensions-missing` (info). ML-KEM key shares travel in IKE_INTERMEDIATE exchanges, and ML-DSA
  certificates and signatures make IKE_AUTH larger than one packet, so a gateway without both cannot move
  to post-quantum IKE whatever its proposals say. The `capture` source reports the same from recorded
  traffic, for gateways whose clients offered the two extensions.
* With `probe_weak`, four more offers each allow only weak transforms of one kind (DH groups 1, 2 and 5;
  groups 22, 23 and 24, whose FIPS 186-type parameters NIST disallows; DES and 3DES; MD5 and SHA-1) and anything for the rest. A gateway that accepts one would really use that
  weak transform, and gets `ike-weak-algorithm` (high), listing them (`extra.weak_algorithms`).

The probe follows INVALID_KE_PAYLOAD (the gateway wants another group) and COOKIE (the gateway is under
load) as RFC 7296 says, so a gateway sees at most five IKE_SA_INIT requests, a few more if it asks for
cookies. It never sends IKE_AUTH, never authenticates and sends nothing after an answer: each request leaves
a half-open SA on the gateway that times out as an abandoned client's does. Off port 500 the requests carry
the RFC 3948 non-ESP marker, as gateways expect on 4500. A gateway that does not answer becomes an asset in
state `unknown` with the error; UDP gives no way to tell a filtered port from a closed one.

Tested against strongSwan 6.0.4 with `aes256gcm16-prfsha384-x25519-ke1_mlkem768`,
`aes256gcm16-prfsha512-ecp384-ke1_mlkem1024`, `aes256-sha256-modp2048`, `aes128-sha1-modp2048` and
`aes256-sha256-ecp256,3des-sha1-modp1024`, on ports 500, 4500 and a custom one, and a COOKIE under load. In
CI the same cases, and one that accepts group 24, run against a fake gateway that answers as strongSwan
does; groups 22, 23 and 24 and
a gateway older than RFC 9370 were also tested against strongSwan 5.9.13; `KEYCENSUS_STRONGSWAN=host:port`
runs the test against a real one.

## `dtls`: DTLS services (TLS over UDP)

```yaml
- name: voip-and-vpn
  type: dtls
  endpoints:
    - sbc.example.com:5061             # SIP and WebRTC gateways
    - vpn.example.com                  # OpenConnect / AnyConnect DTLS; the port defaults to 443
    - coap-gw.plant.example:5684       # CoAP over DTLS on IoT gateways
  timeout: 5
  probe_legacy: true                   # also offer DTLS 1.0 alone, to see whether it is still accepted
  probe_pqc: true                      # a DTLS 1.3 server on a classical group: does it accept ML-KEM at all?
```

DTLS is TLS for UDP: the media keys of VoIP and WebRTC calls (DTLS-SRTP), the fast path of OpenConnect and
AnyConnect VPNs, CoAP on IoT gateways, RDP over UDP, TURN relays. Migration plans that cover TLS on TCP tend
to miss it. keycensus sends a DTLS ClientHello, as a current client would (DTLS 1.3 and 1.2, X25519MLKEM768
first), answers the server's address check (the cookie in a DTLS 1.2 HelloVerifyRequest or a DTLS 1.3
HelloRetryRequest) and reads the server's first flight. No handshake is completed and nothing is sent after
it. The ClientHello is split into fragments of at most 1,100 bytes, one per datagram, so the ML-KEM key share
crosses any network without IP fragmentation.

One `protocol` asset per endpoint (protocol `DTLS`, name `host:port/udp`): the version, cipher suite and key
exchange group negotiated, `extra.address_validation` (`hvr`, `hrr`, or none), and in `extra.dtls` each
offer's answer. A DTLS 1.2 server's certificate chain is in the clear and each certificate becomes a
`certificate` asset; DTLS 1.3 encrypts it, so for a DTLS 1.3 server keycensus also offers DTLS 1.2 alone
and records the certificate, and the group, from that answer (`extra.dtls12_key_exchange`) when the server
still accepts it. With `probe_legacy`, DTLS 1.0 alone: a server that accepts it gets it in
`weak_versions_accepted`. With `probe_pqc`, a DTLS 1.3 server that chose a classical group is offered only
post-quantum groups, to see whether it accepts one at all.

The TLS rules apply: `tls-weak-protocol` (DTLS 1.0), `tls-weak-cipher`, `tls-no-forward-secrecy`,
`tls13-not-offered` (a DTLS 1.2 answer to a client that offered DTLS 1.3), and the key exchange rules, whose
advice for DTLS says that a hybrid needs DTLS 1.3 (OpenSSL 4.1 or later, wolfSSL 5.x, or the vendor's own
release). Tested in CI against OpenSSL 4.1 (DTLS 1.3 with and without ML-KEM) and OpenSSL 3.0 (DTLS 1.2 and
1.0). A server that does not answer becomes an asset in state `unknown` with the error.

## `opcua` — OPC UA servers

What OT and OPC UA are, how to agree a scan with a plant, and what the findings mean there:
[OT.md](OT.md).

```yaml
- name: plant-opcua
  type: opcua
  endpoints: ["plc-gw.plant.example", "10.40.2.15:4841", "opc.tcp://historian:4840/UA/Server"]   # port defaults to 4840
  timeout: 5
```

Every OPC UA server tells any client what it accepts through GetEndpoints, on a channel opened with the
None security policy: that is how a client finds the secure endpoints in the first place. The collector
sends Hello, opens that channel, asks for the endpoints and closes it. It never creates a session, never
signs in and never reads or writes a node, so it does not touch the process the server controls.

One `protocol` asset per server (`protocol: OPC UA`, location the endpoint URL) and one `certificate` asset
per distinct application instance certificate (with `extra.application_uri` and the policies it is used
for):

* `cipher_suites` lists every security policy and mode offered (`Basic256Sha256 SignAndEncrypt`, `None`);
  `extra.opcua.endpoints` has each one with its security level and the user sign-in types it takes
  (Anonymous, UserName, Certificate, IssuedToken) and how each is protected.
* `key_exchange` is how the session keys of the endpoint a careful client would pick (secured, highest
  security level) are agreed: RSA-OAEP (`rsa-oaep-sha1`, `rsa-oaep-sha256`) for the RSA policies, ECDH
  (`ecdh-p256`, `ecdh-p384`, `x25519` ...) for the ECC ones. All are classical and get
  `quantum-vulnerable-key-exchange` (medium); OPC UA has no post-quantum policy yet, and the remediation says
  so.
* `opcua-no-security` (high): an endpoint with security mode None, which lets anyone who reaches the port read
  and write without signing or encryption; the title says when anonymous users are let in on it too.
* `opcua-deprecated-policy` (high): Basic128Rsa15 or Basic256, both deprecated by OPC 10000-7 (RSA PKCS#1
  v1.5 and SHA-1).
* `opcua-cleartext-sign-in` (high): user name and password (or an issued token) accepted on an endpoint with
  no security, with no token security policy to encrypt it.

Sign-only endpoints (`extra.opcua.sign_only`) are recorded but get no finding: signing protects the values
from tampering, and many plants accept that their values can be read. Controls are IEC 62443-3-3 (SR 3.1,
SR 4.1) and NIST SP 800-82. Under the `cnsa` pack, ECC_nistP384 is CNSA 1.0 and everything else is in neither
suite.

Tested against the asyncua server (in CI) with None, Basic128Rsa15, Basic256, Basic256Sha256 and
Aes256_Sha256_RsaPss endpoints, and against a fake server for ECC policies, responses split into chunks and
ERR messages. A server that does not answer, or is not OPC UA, becomes an asset in state `unknown` with the
error. **Scan plant networks only with the plant's agreement**: GetEndpoints is harmless to a server, but OT
teams want to know about any traffic to their controllers.

## `network` — discovery

```yaml
- name: dc-east
  type: network
  cidrs: [10.20.0.0/22, 10.20.8.15]
  exclude: [10.20.1.0/28]          # never touched, not even a TCP connect
  ports: {443: tls, 8443: tls, 389: ldap-starttls, 636: ldaps, 3269: ldaps, 22: ssh}   # the default
  connect_timeout: 1.0
  timeout: 5
  concurrency: 64
  max_hosts: 4096                  # larger ranges are refused unless you raise this
  allow_public: false              # public addresses are refused unless you set this
  probe_legacy: false
  probe_pqc: true
  probe_http: false                # one HEAD / on each TLS port, for the Server header and the CPE name
  resolve_names: false             # reverse DNS for each endpoint found
```

Finds endpoints nobody listed. First a plain TCP connect to every host and port in range (no raw packets,
no root, no SYN scan), then a probe on each open port: `tls` and `ldaps` get the `tls` collector's
handshake and key exchange probe (a `protocol` asset and the leaf `certificate`), `ssh` gets the `ssh`
collector's KEXINIT read. `ldap-starttls` (389) sends the LDAP StartTLS request first, then runs the TLS
probes. A port marked `ike` (UDP 500 or 4500, not in the default) has no connect pass: every host in range
gets the `ike` collector's requests (`probe_ike_weak: false` to send one), and the ones that answer are VPN
gateways. A port marked `dtls` gets the `dtls` collector's offers in the same way; to probe DTLS on a port
that `tls` also uses, write the key as `443/udp: dtls`. A port marked `opcua` (4840, not in the default) gets
the `opcua` collector's GetEndpoints. Every
asset carries `extra.service` and `extra.discovered_by: network`. A port that is open but does
not speak the expected protocol is logged and skipped.

An LDAP server that answers but refuses StartTLS (no certificate configured) is reported as a `protocol`
asset with `protocol: LDAP` and `extra.starttls_error`, and gets an `ldap-cleartext` finding (medium): simple
binds to it send passwords in the clear. Domain controllers answer StartTLS on 389 once they have an LDAPS
certificate.

**Only scan networks you are authorized to scan.** The defaults are deliberately small: private,
loopback and link-local ranges only, at most 4096 addresses, six ports. Raising `max_hosts` or setting
`allow_public` should be a written decision. A /22 with the default ports is about 6,000 connects; if every
port is filtered (each connect waits out `connect_timeout`) that is roughly 100 seconds at the defaults.

## `capture`: recorded traffic and Zeek logs

```yaml
- name: span-port
  type: capture
  paths: [/data/pcap, /opt/zeek/logs/current]   # pcap and pcapng files (gzip too), and Zeek logs
  depth: 4                                      # how far below each path to look
  max_packets: 20000000                         # per file; a larger capture is read up to here
```

The `tls`, `ssh`, `ike` and `network` sources ask each server what it offers. This one sends nothing: it
reads what clients and servers actually negotiated, from recordings someone else made. That is the way to
inventory networks where probing is not allowed (plant networks, production segments behind a change
freeze), to find servers nobody listed because nobody knew they were busy, and to see what the clients bring:
how many already offer a post-quantum group, and how many servers turn them down.

| Input | What is read |
|---|---|
| pcap, pcapng (`*.pcap`, `*.pcapng`, `*.cap`, gzipped too) | Each TCP connection is put back together far enough to read its handshake. TLS: the ClientHello (versions, groups, signature schemes, server name) and the ServerHello (version, cipher suite, group), a HelloRetryRequest included; in TLS 1.2 and earlier also the certificate chain and the ServerKeyExchange (group and signature). SSH: both banners and both KEXINIT messages, so the negotiated key exchange, host key, cipher and MAC are the ones RFC 4253 picks. IKEv2: IKE_SA_INIT on UDP 500 and 4500, with ML-KEM as an additional key exchange (RFC 9370). QUIC v1: the Initial packets of HTTP/3, whose keys come from the connection ID (RFC 9001), so the ClientHello and ServerHello inside are read without any secret. DTLS 1.0, 1.2 and 1.3: the ClientHello and the server's first flight, across HelloVerifyRequest and HelloRetryRequest cookies, with the DTLS 1.2 certificate chain and key exchange. Ethernet (with VLAN tags), Linux cooked capture, loopback and raw IP; IPv4 and IPv6 |
| Zeek `ssl.log` | Version, cipher suite, group (`curve`), server name and the certificate chain (`cert_chain_fps`, or `cert_chain_fuids` in older Zeek), for TLS and DTLS |
| Zeek `x509.log` | The certificates: key type and size, curve, signature algorithm, validity, SANs |
| Zeek `ssh.log` | The server's banner, and the key exchange, host key, cipher and MAC negotiated |
| Zeek `quic.log` | Which `ssl.log` entries were HTTP/3 |

Zeek logs are read in TSV or JSON, rotated and gzipped (`ssl.2026-12-24-09-00-00.log.gz`) included.
Detection in a pcap is by content, not port: TLS on 8443 or SSH on 2222 is found like any other.

One `protocol` asset per server address and port (protocol `TLS`, `DTLS`, `SSH`, `IKEv2`, `QUIC`, `OpenVPN`
or `WireGuard`, or a plaintext protocol: see below), with
`extra.capture`: the number of sessions and of distinct clients, first and last seen, and counts of the
versions, cipher suites and key exchanges negotiated. `key_exchange` is the classical group if any session
used one, so one classical session is enough for `quantum-vulnerable-key-exchange`; the groups negotiated are
in `extra.key_exchange.seen`. Where the ClientHello or the client's KEXINIT was seen, it also counts the
clients that offered a post-quantum group (`clients_offering_pq_key_exchange`) and the sessions where the
server chose a classical one anyway (`pq_offered_but_not_chosen`). The finding's advice follows from that: if
clients offered the hybrid and the server declined, the server is the one to change; if the server already
negotiates it with clients that offer it, the classical sessions come from old clients.

Certificates from TLS 1.2 handshakes and from `x509.log` become `certificate` assets, with the endpoints
that served them in `extra.served_by`, and get the certificate rules. TLS 1.3 encrypts the certificate, so
for a TLS 1.3 server it comes only from the `tls` source (Zeek cannot see it either). The existing rules
apply as they do to probed endpoints: `tls-weak-protocol`, `tls-weak-cipher`, `tls-no-forward-secrecy`,
`tls13-not-offered` (only when a client offered TLS 1.3 and got 1.2), `ssh-weak-algorithm`,
`ike-weak-algorithm`, `quic-key-exchange-differs`.

### VPN tunnels on the wire

OpenVPN is recognised by its first packet, on any port, over UDP and TCP, whatever protects its control
channel. Each server is a `protocol` asset (protocol `OpenVPN`, `host:port/udp`, or `host:port` over TCP) with
`extra.openvpn.control_channel`, the number of sessions per protection (`none`, `tls-auth`, `tls-crypt`,
`tls-crypt-v2`). Without protection or with `tls-auth`, the TLS handshake inside the control channel is in the
clear: it is read like any other, so the asset gets the version, cipher suite and key exchange group, and the
key exchange rules apply with OpenVPN's own advice (X25519MLKEM768 in `tls-groups`). `tls-crypt` and
`tls-crypt-v2` encrypt the handshake; the asset then says so in `extra.note`, and the key exchange is read
from the configuration by the `files` source instead.

WireGuard is recognised by its handshake: an initiation (148 bytes) and the response (92 bytes) that names
it. The peer that answered is the asset (protocol `WireGuard`, `key_exchange: x25519`), with the number of
`handshakes` and `peers`, and gets `quantum-vulnerable-key-exchange`. Whether the peers use a
`PresharedKey` is not visible in traffic, so the advice covers both cases. Together with the `files`
source, this shows the tunnels nobody wrote down next to the ones in configuration files.

### Protocols with no encryption

The same captures show servers that carry data or logins with no encryption at all. The protocols
recognised, by content (LDAP on 389 and 3268, Modbus on 502, SNMP on 161 and 162):

| Protocol | In the clear | Not counted |
|---|---|---|
| HTTP | Any request; `Authorization: Basic` or `Bearer` counts as credentials | A redirect to HTTPS; a CRL, certificate or OCSP download (signed content) |
| FTP | Sessions, and `PASS` before `AUTH TLS` | Sessions that send `AUTH TLS` first |
| SMTP | Sessions, `AUTH` and `MAIL` before `STARTTLS` | Sessions that send `STARTTLS` first |
| Telnet | Every session; a login prompt counts as credentials | |
| LDAP | Operations, and a simple bind with a password | Sessions that start with StartTLS |
| SNMP v1, v2c | Every request: the community string is the credential | SNMPv3 |
| Modbus/TCP | Every session, and which ones wrote to the device | |
| DNP3 | Sessions with neither Secure Authentication nor TLS, and which ones sent control or write requests | Sessions protected by Secure Authentication |

Each server is a `protocol` asset with `extra.cleartext`: `sessions_in_clear`,
`sessions_with_credentials`, `sessions_upgraded_to_tls`, and where they apply `redirects_to_https`,
`pki_downloads`, `mail_in_clear` and `sessions_with_writes`. `cleartext-protocol` (medium) names the
protocol to move to; `cleartext-credentials` (high) adds that the credentials that crossed should be
changed. Only counts are kept: no request, user name, password or community string. These assets are not
counted among endpoints whose key exchange could not be probed.

DNP3 is recognised by its link frames (start octets, length and header CRC) on any TCP port. Each outstation
is a `protocol` asset (protocol `DNP3`, `protocol_version: SAv5` when Secure Authentication was seen) with
`extra.dnp3`: sessions with and without Secure Authentication, the MAC algorithms, key wrap algorithms and
update key change methods seen, which of them are weak, and whether aggressive mode was used. Frames are
read through their CRC blocks and transport segments; no point value, key or user name is kept.
`dnp3-sa-weak-algorithm` (medium) reports SHA-1 MACs and the SHA-1 or RSA-1024 key change methods. TLS on
port 802 is named Modbus/TCP Security and on port 19999 DNP3 over TLS (IEC 62351-3), in
`extra.application`. Tested in CI on traffic recorded live from three outstations and a master built on
cB-Sigma/dnp3, an open-source DNP3 stack with Secure Authentication v5. [OT.md](OT.md) has the details.

Client addresses are counted, never stored, and nothing beyond QUIC Initial packets is decrypted (their keys
are public by design). A capture that starts mid-connection still works: the side that sends the ClientHello
is the client. Fragmented IP packets and connections whose first segments are missing are skipped. The
source runs offline. Tested in CI on traffic recorded with tcpdump from OpenSSL, OpenSSH and aioquic, and on
the logs Zeek 9.0 writes from the same capture; and on OpenVPN 2.6 (no protection, `tls-crypt`, TCP),
wireguard-go, an HTTP login and an SNMP v2c request recorded live between two network namespaces. The unit
tests replay recordings of OpenVPN with `tls-auth` (SHA-1 and SHA-256) and `tls-crypt-v2`, and of real FTP,
SMTP, Telnet, LDAP and Modbus servers.

## `kubernetes` — secrets and cert-manager

```yaml
- name: prod-cluster
  type: kubernetes
  # kubeconfig: ~/.kube/config     # default: the in-cluster service account, else $KUBECONFIG
  # context: prod
  namespaces: []                   # default: every namespace
  tls_secrets: true                # kubernetes.io/tls: the leaf certificate in tls.crt
  opaque_secrets: true             # Opaque: any value that is a key, certificate or keystore
  include_chain: false             # also intermediates in tls.crt and ca.crt
  cert_manager: true               # Certificate, Issuer, ClusterIssuer
  find_consumers: true             # pods and ingresses that use each secret
  keystore_passwords: [{password_env: KEYSTORE_PASSWORD}]
```

Needs `pip install "keycensus[kubernetes]"`. For each TLS secret, a `certificate` asset for the leaf with
`extra.key_algorithm` and `extra.key_matches_certificate` (a `tls.key` that does not match `tls.crt` breaks
the workload at its next restart). Opaque secret values go through the same reader as the `files`
collector, so a JKS or PKCS#12 keystore a Kafka broker or Java service keeps in a secret is read entry by
entry, with the same `keystore-weak-protection` finding. Values that are not key material are not decoded.

cert-manager Certificates are matched to their secret: the asset gets `extra.cert_manager` (issuer, issuer
type such as `acme (https://acme-v02...)`, `ca`, `vault`; private key algorithm and size; rotationPolicy;
renewBefore; Ready) and `rotation_enabled: true`. A Certificate whose secret is not readable or not issued
yet is reported from its spec. `rotationPolicy: Never`, the default before cert-manager 1.18, reuses the
private key at every renewal and gets `key-reuse-on-renewal` (low).

`used_by` lists the pods (by owner, such as `payments/ReplicaSet/api-7d9f`) that mount the secret as a
volume or read it into env vars, and the ingresses that terminate TLS with it.

Kubernetes RBAC cannot grant read access to TLS secrets only: `get`/`list` on secrets returns every value.
keycensus keeps only descriptions, but scope the grant with namespaced RoleBindings if that matters to you,
and set `namespaces:` to the same list. A namespace in that list without a RoleBinding is a coverage gap
(the source is partial and `keycensus doctor` names it); ClusterIssuers, which a RoleBinding cannot grant,
are an optional read, so only their issuer type is missing.
[`deploy/kubernetes/keycensus-reader.yaml`](../deploy/kubernetes/keycensus-reader.yaml) has the ClusterRole;
the Helm chart creates the same with `rbac.kubernetesSource: true`. CI runs the collector against kind with
cert-manager, with exactly that narrowed RBAC (the `kubernetes` job).

## `github` and `gitlab` — developer and deploy keys

```yaml
- name: github-acme
  type: github
  organization: acme                 # members' keys, and the deploy keys of every repository not archived
  token_env: GITHUB_TOKEN            # classic: read:org; fine-grained: Members read, Administration read
  # url: https://ghe.example.com/api/v3     # GitHub Enterprise Server
  # users: [alice]                   # instead of, or as well as, the members
  # repositories: [acme/api]         # deploy keys of these repositories only
  # deploy_keys: false
- name: gitlab-prod
  type: gitlab
  url: https://gitlab.example.com
  token_env: GITLAB_TOKEN            # read_api
  # group: platform                  # this group's members and projects, with subgroups (default: the instance)
  # users: [carol]
  # settings: false                  # do not read the SSH key restrictions
```

Each SSH key is read with the same code as SSH key files, so the usual rules apply: RSA and ECDSA keys get
`quantum-vulnerable` (low), RSA under 2048 bits `weak-key-size`, DSA `weak-algorithm`, and the hybrid
`ssh-mldsa44-ed25519` key counts as post-quantum. A key in the experimental `ssh-mldsa44-ed25519@openssh.com`
format, which OpenSSH 10.6 and GitLab reject, gets `ssh-experimental-pq-key`. GPG keys are read from the
OpenPGP key packet: RSA and DSA with their size, ECDSA, EdDSA and ECDH with their curve, and the post-quantum
composites of draft-ietf-openpgp-pqc by their algorithm number.

| Platform | What is read | Fields kept |
|---|---|---|
| GitHub | `/orgs/{org}/members`; for each member `/users/{login}/keys`, `/ssh_signing_keys` and `/gpg_keys`; `/orgs/{org}/repos` and each repository's `/keys` | usage (`auth`, `signing`, `deploy`), title, created, expiry, `can_sign`, and for deploy keys `read_only`, `added_by` and last use |
| GitLab | `/users` (or the group's members); for each user `/users/{id}/keys` and `/gpg_keys`; `/deploy_keys`, or each project's `/deploy_keys` without administrator rights; `/application/settings` | usage (`auth`, `signing`, `auth_and_signing`, `deploy`), title, created, expiry, last use, and the projects a deploy key can write to |

An expired key is in state `deactivated`. Bots are skipped on GitLab. A repository or user the token cannot
read is a coverage gap, so a scan that missed part of an organization reads as partial.

With an administrator's token, `gitlab` also reads the instance's SSH key restrictions (Admin > Settings >
General > Visibility and access controls) into a `protocol` asset (`protocol: SSH key policy`; the key types
allowed are in `cipher_suites`). If DSA keys are allowed, or RSA keys under 2048 bits, it gets
`ssh-key-policy-weak` (medium). Keys already added are not removed when the rules change, which is why each key
is listed as well. GitLab does not say through the API whether it runs in FIPS mode.

Tested against recorded API shapes with `responses` (an organization, a GitLab instance with and without an
administrator's token, denied repositories and settings), not yet against a live GitHub organization or GitLab
instance.

## `git` — how commits and tags are signed

```yaml
- name: repos
  type: git
  paths: [/srv/git/payments-api, /srv/git]   # a repository, or a folder that holds repositories
  since: 365d             # the window of commits counted: a number of days, or a date (2026-01-01)
  refs: head              # head: the checked-out branch; all: every local branch
  max_commits: 20000      # per repository, newest first
  depth: 2                # how far below a folder to look for repositories
```

git keeps each signature as an ASCII-armored block: in a commit's `gpgsig` header, or at the end of an annotated
tag's message. All three formats git writes name the signer's key well enough for an inventory:

| Format | Written by | What keycensus reads |
|---|---|---|
| OpenPGP | `gpg.format openpgp` (the default) | Public key algorithm, hash and issuer fingerprint from the signature packet. An RSA key's size comes from the signature value, which is as long as the modulus; an ECDSA curve from the length of r. The post-quantum composite codes are recognised. |
| SSH (SSHSIG) | `gpg.format ssh` | The whole public key: type, size and fingerprint, including the hybrid `ssh-mldsa44-ed25519`. |
| X.509 (CMS) | gitsign, smimesign | The signer's certificate: algorithm, size, subject and issuer; `sigstore: true` for gitsign's short-lived Fulcio certificates. |

For each repository there is one `protocol` asset, `protocol: git signing`, whose `extra.git_signing` holds the
commits in the window (`signed`, `unsigned`), the counts `by_format` and `by_algorithm` (`RSA-4096`, `Ed25519`,
`ML-DSA-44`, `ECDSA P-256` …), the same counts per month in `monthly`, and the annotated and lightweight tags.
`monthly` is what shows a repository moving from RSA signing to ML-DSA.

Each signing key seen is a `key` asset (public key, purpose `verify`) with the repositories it signed in,
`commits_signed`, `tags_signed`, `first_signed`, `last_signed`, the hashes its signatures used and the
committers who used it. Keys in an SSH allowed-signers file (`gpg.ssh.allowedSignersFile`, or
`.allowed_signers` / `.gitsigners` in the repository) are listed with their principals, so a key that may sign
but never has shows up. The usual key rules apply (an RSA or ECDSA signing key is quantum-vulnerable), and:

| Rule | When |
|---|---|
| `git-signature-weak-hash` (medium) | a key signed commits or tags over SHA-1, MD5 or RIPEMD-160 |
| `git-commits-unsigned` (info) | a repository with signed commits also has unsigned ones in the window |

Signatures are described, not verified: no keyring, allowed-signers file or trust store is consulted. git runs
read-only (`rev-list`, `cat-file`, `for-each-ref`, `config --get`) with `safe.directory=*`, so it never
fetches, changes refs or runs hooks, and can read repositories another account owns. Point it at mirrors or CI
clones; a shallow clone only shows the commits it has.

## `ct` — Certificate Transparency

```yaml
- name: public-certs
  type: ct
  domains: [example.com, example.org]
  include_subdomains: true           # default
  provider: certspotter              # or crtsh
  api_key_env: CERTSPOTTER_API_KEY   # optional; raises Cert Spotter's free allowance
  include_expired: false
  expected_issuers: ["Let's Encrypt", "DigiCert"]
  max_certificates: 5000
```

Publicly trusted CAs log every certificate they issue, so CT shows certificates that never made it into a
register: a vendor-built marketing site, a forgotten test host, or a certificate someone obtained for your
name. Each becomes a `certificate` asset with key algorithm and size, issuer, SANs and expiry, so the expiry,
weak-key and quantum rules apply to it. `extra.precertificate` marks entries where only the precertificate
was logged; `extra.revoked` comes from Cert Spotter.

With `expected_issuers`, a certificate from any other CA gets `ct-unexpected-issuer` (high). Matching is a
case-insensitive substring of the issuer DN or Cert Spotter's friendly name. CAA records are the matching
control on the CA side.

Cert Spotter (SSLMate) returns the certificates themselves, one entry per issuance. Without an API key its
free allowance is a few queries an hour; with one it covers large estates. crt.sh needs no key, lists
entries and is then asked for each certificate (`max_certificates` caps that); it is often slow or
returning errors, which keycensus retries. Both honour `Retry-After` on HTTP 429, with one exception:
Cert Spotter with no API key stops at the first 429, because the free allowance is hourly and waiting a
minute does not lift it. The error and `keycensus doctor` both name the `api_key_env` setting.

## `code` — source code

```yaml
- name: payments-repo
  type: code
  paths: [/src/payments-api, /src/batch-jobs]
  exclude: ["docs/**"]               # added to .git, node_modules, vendor, build, target, venv ...
  hardcoded_keys: true
  api_usage: true
  skip_tests: false
  max_file_bytes: 1000000
```

**Hard-coded keys.** Every file is checked for private keys: PEM blocks, including ones pasted into string
literals with escaped newlines, Java or JavaScript string concatenation, Python implicit concatenation and
YAML block scalars; OpenSSH private keys; committed keystores (.p12, .pfx, .jks ...). Each key becomes a `key`
asset with `extra.hardcoded`, the file and the line, and gets `hardcoded-private-key` (critical). Text that
looks like a key but does not parse (`REPLACE_ME` placeholders) is ignored, and so are certificates and
public keys. Keys under a test path (`tests/`, `fixtures/`, `testdata/`, `*_test.go` ...) are reported
with `extra.test_path` and the finding says so, because test keys sometimes are production keys. The
inventory holds the algorithm, size and fingerprint, never the key.

**API usage.** One `algorithm` asset per algorithm, size, curve and mode per repository, with every call
site in `extra.occurrences` (file, line, API, language, and for a call read through a constant or wrapper,
its confidence and what it was read through) and in the CBOM as CycloneDX `evidence.occurrences`. Calls in
strings and comments do not count, constants and one level of wrapper functions are followed, and calls whose
algorithm stays a variable are listed as unresolved: [CODE-ANALYSIS.md](CODE-ANALYSIS.md) has the rules and
the measured accuracy.

| Language | Recognised |
|---|---|
| Python | `hashlib`, `cryptography` (hashes, ciphers and modes, RSA/EC/DSA/Ed25519/X25519 key generation), pycryptodome (`AES.new` with its mode, DES, DES3, ARC4, RSA, ECC, `MD5.new` and the other hashes) |
| Java, Kotlin, Scala, Groovy | `Cipher.getInstance` (a bare `"AES"` is AES/ECB in SunJCE, and reported so), `MessageDigest`, `KeyPairGenerator` with the `initialize` size or curve, `KeyFactory`, `KeyGenerator`, `Signature` (SHA1withRSA reports SHA-1 too), `KeyAgreement`, `KEM` (ML-KEM) |
| Go | `crypto/md5`, `sha1`, `sha256`, `sha512`, `des`, `rc4`, `rsa.GenerateKey` size, `ecdsa`/`ecdh` curves, `ed25519`, `crypto/mlkem` |
| JavaScript, TypeScript | Node `createHash`, `createCipheriv`/`createCipher` cipher strings, `generateKeyPair(Sync)` with modulus or curve; WebCrypto algorithm objects |
| C# | `MD5`/`SHA1`/... `.Create()` and `*CryptoServiceProvider`, `DES`, `TripleDES`, `RC2`, `Aes`, `CipherMode.ECB` set on a cipher created just above, `RSA.Create(size)`, `ECDsa` curves, `HashAlgorithm.Create` and `SymmetricAlgorithm.Create` by name |
| C, C++ | OpenSSL `EVP_*` digests and ciphers (`EVP_aes_128_ecb` gives AES-128/ECB), `EVP_get_digestbyname`, `EVP_get_cipherbyname`, `EVP_MD_fetch` and `EVP_CIPHER_fetch` by name, `MD5`/`SHA1` calls, RSA key generation sizes, `NID_*` curves, `EVP_PKEY_CTX_new_from_name` |

Findings: `weak-hash` (MD5, SHA-1), `weak-cipher-mode` (ECB), `weak-algorithm` (DES, 3DES, RC4, RC2,
Blowfish), `weak-key-size`, and the quantum rules, so RSA and ECDH call sites land in the migration plan
with their locations. ML-KEM call sites are inventoried as quantum-safe. A line with `keycensus:ignore` (or
the line after it) is skipped; use it for the MD5 that computes a cache key, and write why after the
marker:

```python
etag = hashlib.md5(body).hexdigest()  # keycensus:ignore cache key, not security
```

Every skipped line is kept in the source's coverage (`ignored`: file, line, reason, what was skipped) and
listed in the report under "Ignored lines", so a reviewer sees what was waved through and why. Turn on the
`ignore-without-reason` rule in a policy pack to make the reason mandatory: a marker with no reason then
skips nothing, and the line is reported with a finding that names it.

When a repository has a `CODEOWNERS` file (at the root, in `.github/`, `.gitlab/` or `docs/`), each finding
records the owners of the files it was found in as `extra.codeowners`, using GitHub's matching rules (the
last matching line wins). `keycensus triage` uses them as the owner when no application claims the finding
([TRIAGE.md](TRIAGE.md)).

Detection covers each language's standard APIs and the libraries listed; other crypto libraries are not
read. A call whose algorithm comes from configuration at run time (`Cipher.getInstance(name)` with `name` read
from a settings file) cannot be read from the code: it is listed with the source's coverage as unresolved,
with `origin: configuration` and what reads it, shown in the report under "Calls the code scan could not
read" and counted by `keycensus doctor`. Each call's origin (in code, a constant, configuration) adds up per
application to whether swapping its algorithms is a code or a configuration change
([CODE-ANALYSIS.md](CODE-ANALYSIS.md#where-the-algorithm-comes-from)). The
collector reads the working tree, not git history: pair it with gitleaks or trufflehog for secrets that were
committed and removed. Scanning two open-source JWT libraries (node-jsonwebtoken, jjwt) took 0.2 and 1.1
seconds; every key found was a test key, correctly flagged as such.

## `crypto-libs`: crypto libraries in programs and container images

```yaml
- name: app-servers
  type: crypto-libs
  paths: [/usr/lib, /usr/local/bin, /opt/payments]   # files or folders: programs and shared libraries
  image_archives: [/scans/api-1.4.tar]                # `docker image save` output or an OCI layout tar
  images: [ghcr.io/acme/api:1.4]                      # saved with the local docker CLI first
  containers: true                                    # say which containers on this host use each image
  max_file_mb: 256
  # skip_missing: true                                # a path that is not there is left out, not reported as a gap
```

A TLS scan shows what a server negotiates today. This shows which TLS library each program carries and
whether that version could offer post-quantum key exchange after an upgrade or a configuration change,
including clients and batch jobs that never listen on a port. Each library found is an asset of kind
`library` (one per library, version and file), and the CBOM lists it as a CycloneDX `library` component
with a `pkg:generic` purl.

Versions come from strings the libraries carry; nothing is run. ELF, Mach-O and PE files are read in 8 MB
chunks, so a 500 MB binary is not loaded whole. In an image, layers are applied in order and whiteouts
remove files, so a library deleted in a later layer is not reported.

| Library | Evidence | Post-quantum hybrid (X25519MLKEM768) |
|---|---|---|
| OpenSSL | `OpenSSL 3.0.13 30 Jan 2024`, with the `OPENSSLDIR:` string that only the library itself holds (a program that links OpenSSL dynamically carries the header text but not the library) | on by default from 3.5.0 |
| Go crypto/tls | the Go version in the build info of a program that links crypto/tls | on by default from 1.24 |
| NSS | the version inside libnss3 | can be enabled from 3.105, on by default from 3.118 |
| LibreSSL | `LibreSSL 4.3.2` | can be enabled from 4.3.1 |
| GnuTLS | `GnuTLS 3.8.3` in its logging banner | experimental from 3.8.8, if the build has an ML-KEM backend |
| wolfSSL | `wolfSSL 5.8.0`, or the name only | from 5.8.0, if built with ML-KEM |
| Mbed TLS | `Mbed TLS 3.6.1` | none |
| BoringSSL | the name only: BoringSSL has no versions | since 2024, but an older build cannot be told apart, so `unknown` |

Each asset has `extra.pq_hybrid` (`default`, `supported`, `build-dependent`, `no` or `unknown`), the reason,
and for OpenSSL `extra.end_of_support`, the end of upstream support for that release line.

Findings: `crypto-library-end-of-support` (high) once that date has passed, `crypto-library-no-pq-hybrid`
(low) for a version that cannot offer hybrid key exchange, and `crypto-library-pq-not-default` (info) when it
can but only if enabled or built in. A library under /usr/lib, /lib64, /usr/bin or C:\Windows\System32 is
the OS vendor's to fix, and the finding says that distributions backport fixes under the old version number
(Ubuntu 24.04's OpenSSL 3.0.13 still gets security fixes); a library in a container image is yours, because you
rebuild the image.

With `containers: true`, each library in an image also records the containers made from it (`docker ps -a`, which
changes nothing), and an old OpenSSL in an image no container uses is `crypto-library-unused-image` (low) instead:
delete the image, or pull it before using it. Set it when the scanning host is the one that runs the containers; the
[Ansible playbook](../deploy/ansible/README.md) does. It also records the Compose service and folder, so the report
can give the commands to update it. Of an image's environment only the base images' version variables are read
(`NGINX_VERSION`, `NODE_VERSION` and the like), never the others, which can hold secrets.

Without docker on the scanning host, `images:` is a coverage gap; save the image elsewhere and list the tar
under `image_archives:`. Only the first platform of a multi-platform index is read.

## `dependencies`: cryptography packages in lockfiles and SBOMs

```yaml
- name: deps
  type: dependencies
  paths: [/srv/git/payments-api, /srv/git]   # repositories or folders: lockfiles are found inside
  sboms: [sboms/payments-api.cdx.json]        # CycloneDX JSON SBOMs (optional)
  depth: 6                                    # how far below each path to look
```

The `code` source sees the crypto calls an application makes; this one sees the cryptography packages it
pulls in, including ones no call in the repository names directly. Lockfiles and SBOM components are matched
against a list of cryptography packages, `keycensus/data/crypto-packages.yml`: JWT and JOSE libraries, Bouncy
Castle, pyca/cryptography, pycryptodome, node-forge, `golang.org/x/crypto`, SSH libraries, and the
post-quantum libraries (`@noble/post-quantum`, Cloudflare CIRCL, liboqs bindings, RustCrypto `ml-kem` and
`ml-dsa`).

| Ecosystem | Read from |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml` |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements*.txt` (pinned with `==`) |
| Maven | `gradle.lockfile`, `pom.xml` (versions written in the file or its properties) |
| Go | `go.mod` |
| NuGet | `packages.lock.json`, `*.csproj` (`PackageReference`) |
| Cargo | `Cargo.lock` |
| any | CycloneDX JSON SBOMs, from each component's purl |

Each package and version found is a `library` asset with `extra.does`, `extra.algorithms`, the lockfiles it
came from, and `extra.pq`: `provides` (a post-quantum library), `yes` (this version has ML-KEM or ML-DSA),
`upgrade` (a later version does: `pq_from` names it) or `none`. The project the lockfile belongs to (the name
in `package.json`, `pyproject.toml` or `go.mod`, else the folder; for an SBOM, its `metadata.component`) is the
asset's consumer (`used_by`, type `application`, id the project name), so an application declared under
that name links to it.

| Rule | When |
|---|---|
| `crypto-dependency-unmaintained` (medium) | the package is no longer developed; the finding names its successor |
| `crypto-dependency-pq-upgrade` (info) | the version in use predates the package's first post-quantum release |
| `crypto-dependency-quantum-vulnerable` (info) | the package offers only classical public-key algorithms, in every version keycensus knows of |

Nothing is installed, resolved or fetched. Node's `node_modules`, virtual environments and build folders are
skipped. A version range in a manifest is not a version, so a project without a lockfile is read only where
it pins exact versions. In a merge request, `--fail-on-new-rule 'crypto-dependency-*'` stops a change that adds
one ([CI.md](CI.md)). The list is short on purpose; additions are welcome with a link to the package's release
notes.

## `cbom`: CycloneDX CBOMs from other tools

```yaml
- name: theia
  type: cbom
  paths: [cboms/, vendor/payments-hsm.cdx.json]   # CBOM files, or folders that hold them (*.json, *.json.gz)
  depth: 4                                        # how far below a folder to look
```

Scanners, build plugins and vendors publish CBOMs. This source reads CycloneDX 1.6 and 1.7 JSON, so what
another tool found goes through the same policy, findings and migration plan as what keycensus finds
itself. In a folder, only files that declare `"bomFormat": "CycloneDX"` are read.

| Component | Becomes |
|---|---|
| `certificate` | a certificate: subject, issuer, validity, the public key's algorithm, size and curve (from the linked public key or algorithm), the signature algorithm and its hash, and the SHA-256 of the public key when the CBOM carries it |
| `related-crypto-material` of type private-key, public-key, secret-key or key | a key: algorithm, size, curve, dates, state, and whether an HSM holds it (`securedBy`) |
| `protocol` | a protocol asset: version, cipher suites, and the first TLS group (CycloneDX 1.7 `tlsGroups`) as the key exchange |
| `algorithm` that nothing else in the CBOM uses | an algorithm asset with its call sites: what a code scanner found |
| `library` that is a cryptography library | a library asset with its version and purl |

The algorithms that make up a certificate, a key or a cipher suite are graded through that asset, not on
their own: a CBOM that lists 230 algorithms behind one OpenSSL configuration gives one protocol asset. A
public key that only describes a certificate's subject key is part of the certificate. Other material
(passwords, tokens, nonces, salts) and libraries that are not cryptography libraries are counted in the log
and left out. Key values are never kept; a public key is reduced to its SHA-256.

Each asset has `extra.cbom`: the file, the CBOM's serial number, the tool that wrote it
(`metadata.tools`), the CycloneDX version, the component's `bom-ref`, and where the tool found it
(`evidence.occurrences`, which is also the asset's location). A certificate listed without a fingerprint
is matched to the same certificate found by another source by its public key, names and validity
([IDENTITY.md](IDENTITY.md)), so importing a CBOM of an estate keycensus also scans does not count those
certificates twice. A CBOM keycensus wrote reads back with its own properties: rotation, export,
hardware, FIPS, key exchange, legacy versions accepted, and the exact protocol name. A CBOM does not hold
everything a scan records, so to put keycensus's own scans in one report, use `keycensus merge` on their
`inventory.json` files ([DIFF.md](DIFF.md#several-scans-in-one-report)).

The CBOM's own `vulnerabilities` are not imported: keycensus's policy makes the findings. Tested in CI on
the CBOM CBOMkit-theia (PQCA, pinned commit) writes for a folder of keys and certificates made with
OpenSSL, checked against the `files` source on the same folder; and in unit tests on CBOMkit-theia output,
on keycensus's own CBOM 1.6 and 1.7 read back field by field, and on CBOMs in the shapes the CycloneDX
examples and cbomkit use.

## `terraform`: Terraform and OpenTofu plans and state

```yaml
- name: infra
  type: terraform
  paths: [plan.json, envs/]   # plan or state JSON, terraform.tfstate files, or folders that hold them
  depth: 4                    # how far below a folder to look
```

This source reads the cryptography in infrastructure code before it is deployed: the KMS keys, the
certificates and the TLS policies a plan is about to create, and the private keys Terraform keeps in its
state. keycensus reads files and runs nothing, so it needs no cloud credentials and no Terraform. Make the
files with Terraform or OpenTofu, where the plan already runs:

```bash
terraform plan -out plan.bin && terraform show -json plan.bin > plan.json   # what the next apply makes
terraform show -json > state.json                                            # what the last apply made
tofu plan -out plan.bin && tofu show -json plan.bin > plan.json              # the same with OpenTofu
```

A `terraform.tfstate` (state format 4, on disk or from `terraform state pull`) is read as it is. The binary
`plan.bin` is not: `show -json` turns it into JSON. In a folder, `.terraform/` is skipped and only JSON files
that look like a plan or state are read.

| Resource | Becomes |
|---|---|
| `tls_private_key` | a private key, with `extra.terraform.secret_in_state`: Terraform stores it in plain text in the state. The `terraform-state-private-key` finding reports it |
| `tls_self_signed_cert`, `tls_locally_signed_cert` | a certificate. From state, the certificate itself; from a plan, the key algorithm of the `tls_private_key` it refers to (for a locally signed certificate, the key of its `tls_cert_request`) and its validity period |
| `acme_certificate` | a certificate, and its private key in state unless the certificate came from a request made outside Terraform |
| `aws_acm_certificate` | a certificate: its `key_algorithm`, or the certificate itself when it is imported, with the imported private key reported as kept in state |
| `aws_kms_key`, `aws_kms_external_key` | a key: key spec, usage, automatic rotation (symmetric keys), imported key material |
| `azurerm_key_vault_key` | a key: type, size, curve, operations, HSM or software, and whether a rotation policy is set |
| `google_kms_crypto_key` | a key: algorithm, purpose, protection level, rotation period |
| `vault_transit_secret_backend_key` | a key: Transit key type, exportable, automatic rotation |
| `aws_lb_listener` (HTTPS and TLS) | TLS: the versions the security policy accepts, TLS 1.3, and hybrid post-quantum key exchange for `-PQ-` policies. A listener with no `ssl_policy` gets AWS's API default, ELBSecurityPolicy-2016-08 |
| `aws_cloudfront_distribution` | TLS to viewers (every CloudFront policy offers hybrid key exchange to TLS 1.3 viewers; the default certificate allows TLS 1.0), and the versions allowed to each custom origin |
| `aws_api_gateway_domain_name`, `aws_api_gateway_rest_api`, `aws_apigatewayv2_domain_name` | TLS: legacy `TLS_1_0` and `TLS_1_2`, and the `SecurityPolicy_*` policies, hybrid when `_PQ_` is in the name |
| `azurerm_application_gateway` | TLS: the predefined policy, or the custom policy's minimum version |
| `google_compute_ssl_policy` | TLS: the minimum version |
| `azurerm_storage_account`, `azurerm_linux_web_app`, `azurerm_windows_web_app`, `azurerm_linux_function_app`, `azurerm_windows_function_app`, `azurerm_mssql_server`, `azurerm_redis_cache`, `azurerm_cdn_frontdoor_custom_domain` | TLS: the minimum version, or the provider's default when none is set |

The TLS assets go through the same rules as live endpoints: `tls-weak-protocol`, `tls13-not-offered`, and
`quantum-vulnerable-key-exchange` or `hybrid-key-exchange` where the provider's policy says which key
exchange it offers. Their remediation names the setting to change in the code (`ssl_policy =
"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`, `origin_ssl_protocols = ["TLSv1.2"]`). For Azure and Google
the key exchange is not in the setting, so it is left unknown rather than guessed: scan the deployed endpoint
with the `tls` source for that.

Each asset has `extra.terraform`: the resource address, its type, the action the plan takes (`create`,
`update`, `replace`, `no-op`, or `state`), the file, and the setting a TLS asset was read from. Resources a
plan deletes are left out. Secret values are never kept, only whether the state holds one; a key's public
half, when the state has it, is reduced to its SHA-256, which links the key to the certificates made from
it. Plans and state record no creation dates, so `no-creation-date` is not raised on these assets.

In CI, scan the plan before apply and fail on what you do not want to ship:

```bash
terraform show -json plan.bin > plan.json
keycensus scan -c keycensus.yml -o out --fail-on high
```

The state holds every secret Terraform manages, not only keys. Make the JSON where the state already is (the
job that plans), keep it with the same access as the state, and delete it after the scan. Tested on a plan
and state written by OpenTofu 1.11.2 with the tls, aws and google providers (`tests/fixtures/terraform`).

## `keychain`: macOS Keychain

```yaml
- name: mac-build-01
  type: keychain
  keychains: [system, system-roots, login]   # the default; or paths to .keychain / .keychain-db files
  identities: true
```

Runs `security find-certificate -a -Z -p` on each keychain and `security find-identity` to learn which
certificates have a private key. Neither reads a key or shows a prompt. A certificate with a private key
gives two assets, the certificate and a `key` with the same public key hash, so they show up linked and
the key takes part in `private-key-copied`.

| Name | Keychain | Fix owner |
|---|---|---|
| `system-roots` | /System/Library/Keychains/SystemRootCertificates.keychain | the OS vendor (Apple) |
| `system` | /Library/Keychains/System.keychain | yours, for certificates an admin or MDM added; a public CA's root stays the OS vendor's |
| `login` | ~/Library/Keychains/login.keychain-db | yours |

Run it on the Mac, as each user whose login keychain should be in the inventory. Keys in a smart card or
token keychain are marked hardware-backed; for others `security` does not say, so `hardware_backed` stays
unknown.

## `windows-certstore`: Windows certificate stores

```yaml
- name: web01
  type: windows-certstore
  stores: [LocalMachine\My, LocalMachine\WebHosting, LocalMachine\Root, LocalMachine\CA,
           LocalMachine\AuthRoot, CurrentUser\My]       # the default
  # from_file: exports/web01-certstore.json         # instead of running PowerShell here
```

Runs PowerShell over the `Cert:` drive. For each certificate with a private key it asks the key's provider
for two facts, without exporting anything: the export policy (`exportable`) and the provider name, which
says whether the key is in hardware.

| Provider | `hardware_backed` |
|---|---|
| Microsoft Platform Crypto Provider (TPM), Microsoft Smart Card Key Storage Provider, HSM vendors' providers (SafeNet, nCipher, Utimaco ...) | yes |
| Microsoft Software Key Storage Provider, the classic Microsoft RSA and AES CSPs | no |
| anything else | unknown |

An exportable software key gets the usual `key-exportable` and `key-software-backed` findings, and a key
found on several hosts gets `private-key-copied`.

For hosts where keycensus does not run, run [deploy/windows/certstore.ps1](../deploy/windows/certstore.ps1)
there (through your remote management tool, for example) and give its output to one source per host:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File certstore.ps1 > web01-certstore.json
```

Both the UTF-16 file Windows PowerShell 5.1 writes and PowerShell 7's UTF-8 are read. Key details of
LocalMachine certificates need an administrator: without one the certificates are listed and the keys are a
coverage gap.

Fix owner: AuthRoot is Microsoft's, updated by Windows Update. Root and CA also hold what an admin or Group
Policy added, so a CA certificate there is the OS vendor's only when a public CA or Microsoft runs it;
your enterprise roots stay yours.

P-256 roots: Windows removes trust in the P-256 roots of the Microsoft Trusted Root Program on 2027-02-23. A
P-256 root in Root or AuthRoot that the program trusts gets `chrome-p256-ca`, titled with that date, and its
detail counts the certificates in the inventory that chain to it. A P-256 root there that no public program
trusts (an enterprise root pushed by Group Policy or added by hand) gets `p256-private-root` (info) instead:
Microsoft has not said whether the change reaches it. See [CHROME-P256.md](CHROME-P256.md).

## Writing your own

```python
from keycensus.collectors.base import Collector
from keycensus.model import KIND_KEY, STATE_ACTIVE

class AzureKeyVaultCollector(Collector):
    type_name = "azure-kv"
    requires_extra = "azure"          # for the friendly ImportError message

    def collect(self):
        client = ...                   # whatever SDK
        out = []
        for k in client.list_keys():
            out.append(self.asset(
                kind=KIND_KEY, name=k.name, native_id=k.id,
                algorithm="RSA", key_size=k.key_size, key_type="private-key",
                purposes=["sign", "verify"], created=k.created_on, state=STATE_ACTIVE,
                hardware_backed=k.key_type.endswith("-HSM"), location=client.vault_url,
            ))
        return out
```

Add it to `REGISTRY` in `keycensus/collectors/__init__.py`, add a test with the SDK mocked,
document it here. `self.asset()` fills in `source`/`source_type`/`tags` for you.
