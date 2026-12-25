# Permissions

What each source needs, at the least. Every grant below is a list or metadata read: keycensus never
uses a key, exports one, or reads a secret value other than its own credentials. The one exception is
Kubernetes, where reading a secret's metadata and its value are the same permission. Ready-to-deploy files
are in [`deploy/`](../deploy/README.md). `keycensus doctor` names the grant a source is missing and the file
below that holds it ([DOCTOR.md](DOCTOR.md)).

| Source | Grant | File |
|---|---|---|
| `pkcs11` | A Crypto User (read) role on the partition or slot. Never Crypto Officer or SO. | |
| `vault` | `read` on `sys/mounts`, `list`/`read` on Transit keys and PKI certs, `list`/`read` on `sys/policies/acl` for consumers | [`deploy/vault/keycensus-policy.hcl`](../deploy/vault/keycensus-policy.hcl) |
| `aws-kms`, one account | `kms:ListKeys`, `ListAliases`, `DescribeKey`, `GetKeyRotationStatus`, `ListResourceTags`, `ListGrants`, `GetKeyPolicy`; `ec2:DescribeRegions` for `regions: all` | [`deploy/aws/keycensus-scanner-policy.json`](../deploy/aws/keycensus-scanner-policy.json) |
| `aws-kms`, `organization: true` | The above plus `organizations:ListAccounts` and `sts:AssumeRole` on the member role; the member role in every account | [`deploy/aws/keycensus-member-role.yaml`](../deploy/aws/keycensus-member-role.yaml) (StackSet) |
| `azure-keyvault` | Subscription and vault reads, `keys/read`, `certificates/read`, `keyrotationpolicies/read`, role assignment reads; *Managed HSM Crypto Auditor* on Managed HSMs | [`deploy/azure/keycensus-reader-role.json`](../deploy/azure/keycensus-reader-role.json), [`deploy/azure/README.md`](../deploy/azure/README.md) |
| `gcp-kms` | `resourcemanager.projects.get` and six `cloudkms.*` list/get permissions, at the organization or folder | [`deploy/gcp/keycensus-kms-viewer-role.yaml`](../deploy/gcp/keycensus-kms-viewer-role.yaml) |
| `ciphertrust` | A read-only API user | |
| `keysafe5` | A bearer token or client certificate with read access to keys | |
| `atalla` | No login exists: network reach to the host port, and a security policy that allows `9A` and `7E` for the scanner's client. A TLS client certificate if the host port asks for one | [`deploy/atalla/README.md`](../deploy/atalla/README.md) |
| `f5-bigip` | A user with the Auditor role on all partitions, no terminal access | [`deploy/f5/README.md`](../deploy/f5/README.md) |
| `netscaler` | A system user bound to the built-in `read-only` command policy; plus `show system file` for `read_certificates: true` | [`deploy/netscaler/README.md`](../deploy/netscaler/README.md) |
| `adcs` | A Domain Users account for LDAP; CA *Read* for the account that runs the `certutil` export on each CA | [`deploy/ad/README.md`](../deploy/ad/README.md) |
| `voltage`, `files` (`pem`) | Read access to the export or the folders. Keystore passwords, if you want PKCS#12 contents, through `keystore_passwords` secret references | |
| `kubernetes` | `get`/`list` secrets; `list` pods and ingresses (for `used_by`); `get`/`list` cert-manager certificates, issuers, clusterissuers. RBAC cannot limit secrets to TLS ones, so this reads every value in scope: use RoleBindings per namespace to narrow it | [`deploy/kubernetes/keycensus-reader.yaml`](../deploy/kubernetes/keycensus-reader.yaml), Helm `rbac.kubernetesSource` |
| `github` | A token that can list the organization's members (classic `read:org`; fine-grained Members: read) and, for deploy keys, read each repository's settings (classic `repo` on private repositories; fine-grained Administration: read). Users' public keys need no special right. | |
| `git` | Read access to the repositories (local clones or mirrors) and `git` on the PATH. No network and no credentials. | |
| `gitlab` | A `read_api` token. An administrator's token reads every user, every deploy key and the SSH key restrictions; anyone else's reads the users and projects they can see. | |
| `ct` | Outbound HTTPS to api.certspotter.com or crt.sh. An optional Cert Spotter API key | |
| `code` | Read access to the checked-out repositories | |
| `dependencies` | Read access to the repositories (lockfiles) and the SBOM files. No network. | |
| `cbom` | Read access to the CBOM files. No network. | |
| `capture` | Read access to the capture files and Zeek logs. No network, and no right to capture traffic: someone else records it. | |
| `crypto-libs` | Read access to the folders; for `images:`, the right to run `docker image save` (membership of the docker group, which is root-equivalent: prefer `image_archives:` made by your build) | |
| `keychain` | The user whose login keychain is read; system keychains are world-readable. No admin password | |
| `windows-certstore` | Any user for the certificates; an administrator (or SYSTEM) to read LocalMachine key providers and export policies. Nothing is exported | [`deploy/windows/certstore.ps1`](../deploy/windows/certstore.ps1) |
| `tls`, `ssh`, `ike`, `dtls`, `opcua`, `network` | Network reach to the endpoints (UDP 500 and 4500 for `ike`, the service's UDP port for `dtls`, UDP 443 or the endpoint's port for `tls` with `probe_quic`, TCP 4840 or the server's port for `opcua`). No credentials. Written approval for the ranges and gateways you scan: IKE_SA_INIT requests show up in a VPN gateway's log, and OPC UA servers are on plant networks whose owners must agree. | |

## Actions after approval

Only for [ACTIONS.md](ACTIONS.md), and kept apart from everything above: scans never hold these.

| Action | Grant | File |
|---|---|---|
| `aws-kms-enable-rotation` | `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `kms:EnableKeyRotation` on AWS-generated symmetric keys, in a role only Vault's AWS engine (or the keycensus workload) may assume | [`deploy/aws/keycensus-actions-role.yaml`](../deploy/aws/keycensus-actions-role.yaml) |
| `cert-manager-renew` | `get` on `certificates` and `update` on `certificates/status`, per namespace | [`deploy/kubernetes/keycensus-actions.yaml`](../deploy/kubernetes/keycensus-actions.yaml) |
| Vault, for both | `read` on `aws/creds/keycensus-actions`, `update` on `kubernetes/creds/keycensus-renew` and `sys/leases/revoke`, on an AppRole of its own | [`deploy/vault/keycensus-actions.hcl`](../deploy/vault/keycensus-actions.hcl), [`deploy/vault/keycensus-actions.sh`](../deploy/vault/keycensus-actions.sh) |

## keycensus's own credentials

The credentials above should not sit in environment variables if you can avoid it. Every `*_env`
option has store-backed siblings, configured once in a top-level `secrets:` block:

```yaml
secrets:
  vault: {url: https://vault.example.com:8200, auth: kubernetes, role: keycensus}
  aws: {region: us-east-1}

sources:
  - name: ctm-prod
    type: ciphertrust
    url: https://ctm.example.com
    username: keycensus
    password_vault: secret/data/keycensus#ctm_password       # HashiCorp Vault KV v1 or v2
  - name: corp-pki
    type: adcs
    ldap_url: ldaps://dc01.corp.example.com
    username: svc-keycensus@corp.example.com
    password_aws_secret: arn:aws:secretsmanager:us-east-1:111111111111:secret:keycensus/adcs#password
  - name: nshield
    type: keysafe5
    url: https://keysafe5.example.com
    token_azure_secret: https://kc-kv.vault.azure.net/secrets/ks5-token
```

`_gcp_secret` (Secret Manager) works the same way. Fetched values are cached for `cache_seconds`
(default 300). The audit log records which reference each source used, never the value. Vault can be reached
with a token, Kubernetes auth or AppRole (with a response-wrapped secret ID);
[SECRETS.md](SECRETS.md) has the setup, and [`deploy/vault/keycensus-secrets.hcl`](../deploy/vault/keycensus-secrets.hcl)
is the read-only policy for keycensus's credentials.

### Audit logs for observed use

Reading audit logs ([OBSERVED-USE.md](OBSERVED-USE.md)) needs no permission on the key stores: keycensus reads
files. It needs read access to wherever the logs land (the CloudTrail bucket, the Vault audit file, the Key
Vault diagnostic storage account, a Cloud Logging sink). Those logs name who called which key, so treat the
copies keycensus reads like the rest of its inputs.

## Who can read what keycensus produces

The outputs are a map of every key you own and what is wrong with it. `keycensus serve` therefore
requires a token for `/report.html`, `/cbom.json`, `/inventory.json`, `/findings.json`, `/findings.sarif`, the diffs and
the signed manifest. `/metrics`, `/healthz` and `/livez` stay public by default so Prometheus and
Kubernetes probes need nothing.

```yaml
serve:
  listen: 0.0.0.0
  auth:
    tokens:
      - {name: grafana, token_vault: secret/data/keycensus#grafana_token}
      - {name: auditor, token_file: /run/secrets/kc-auditor}
    # public_paths: []        # protect /metrics too
  tls: {cert_file: /etc/keycensus/tls.crt, key_file: /etc/keycensus/tls.key}
```

Give each reader its own named token: the audit log records which token read which file, so you can
answer "who downloaded the CBOM last week". `serve` refuses to start on a non-loopback address with
no token and no OIDC, unless `allow_unauthenticated: true` says something in front of it authenticates.

### Sign in with your identity provider (OIDC)

People sign in through Entra ID, Okta, Google, Keycloak or any other OpenID Connect provider; machines
send access tokens that provider issued. Tokens and OIDC can be used together.

```yaml
serve:
  listen: 0.0.0.0
  auth:
    oidc:
      issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
      client_id: <application-id>
      client_secret_vault: secret/data/keycensus#oidc_client_secret
      redirect_url: https://keycensus.example.com/oauth2/callback
      allowed_groups: [<group-object-id>]       # at least one allow rule is required
      session_hours: 8
      session_key_env: KC_SESSION_KEY           # the same value on every replica
      accept_bearer_jwt: true                   # machines: client credentials / workload identity
      audience: api://keycensus
      allowed_subjects: [<ci-app-client-id>]
```

A browser that opens `/report.html` without a session is sent to the provider and back to
`redirect_url`; keycensus checks the ID token and issues its own session cookie. `/logout` ends it.
An API client without credentials gets `401` with `WWW-Authenticate: Bearer`.

Who may sign in is decided by `allowed_emails`, `allowed_domains`, `allowed_groups` (matched against
`groups_claim`, default `groups`) and `allowed_subjects` (`sub`, `azp`, `client_id` or `appid`, for
machine tokens). At least one is required. Claims missing from the ID token are read from the
provider's userinfo endpoint, only when it names the same subject.

Per provider:

| Provider | `issuer` | Allow rule that works |
|---|---|---|
| Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` (one tenant, never `common`) | `allowed_groups` with group object ids (enable the groups claim on the app registration), or `allowed_subjects` with app ids. Avoid `allowed_domains` on Entra: the `email` claim is not verified there. |
| Okta | `https://<org>.okta.com/oauth2/default` | `allowed_groups` (add a `groups` claim to the authorization server) |
| Google | `https://accounts.google.com` | `allowed_domains: [your-workspace-domain]` |
| Keycloak | `https://<host>/realms/<realm>` | `allowed_groups` (add the group membership mapper, full path off) |

Register `redirect_url` exactly as configured. keycensus uses the authorization code flow with PKCE,
checks `state` and `nonce`, accepts RS/PS/ES/EdDSA signatures only, and never stores the provider's
tokens.
