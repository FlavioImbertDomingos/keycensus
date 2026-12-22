# keycensus's own credentials

keycensus needs credentials to read your key stores: an HSM PIN, the CipherTrust password, the AD CS bind
password, keystore passwords, a Vault token. None of them belongs in the config file. Every option that holds
one can point somewhere else instead, and the config file then holds only the reference.

| Option | Where the value comes from |
|---|---|
| `pin_file: /run/secrets/hsm-pin` | a file (trailing newline removed) |
| `pin_env: HSM_PIN` | an environment variable |
| `pin_vault: secret/data/keycensus/luna#pin` | HashiCorp Vault KV, v1 or v2, the field after `#` |
| `pin_aws_secret: arn:aws:secretsmanager:...:secret:kc#pin` | AWS Secrets Manager; `#field` reads a JSON secret |
| `pin_azure_secret: https://kc-kv.vault.azure.net/secrets/hsm-pin` | Azure Key Vault secret |
| `pin_gcp_secret: projects/acme/secrets/hsm-pin` | Google Secret Manager, latest version |
| `pin: ...` | inline, the last resort |

They are checked in that order and the first one present wins. The same works for `password`, `token`,
`client_secret` and every other credential option, inside `keystore_passwords` lists, and for the tokens
`keycensus serve` accepts. Values are cached for `cache_seconds` (default 300) and never logged; the audit
log records the reference (`pin_vault=secret/data/keycensus/luna#pin`) as the credential a scan used.

## HashiCorp Vault with AppRole

AppRole suits a scanner on a VM or a CI runner: a role ID that says which role, and a secret ID that proves
it. keycensus logs in with both, gets a short-lived token whose only policy reads `secret/data/keycensus/*`,
and reads each credential from there.

```yaml
secrets:
  vault:
    url: https://vault.example.com:8200
    auth: approle
    role_id_file: /etc/keycensus/role-id            # or role_id_env, or role_id inline: it is not a secret
    secret_id_file: /run/keycensus/secret-id.wrapped  # or secret_id_env; never inline
    secret_id_wrapped: true                          # the file holds a response-wrapping token
    # mount: approle                                 # if AppRole is enabled at another path
    # namespace: ops                                 # Vault Enterprise
    # verify_tls: /etc/ssl/vault-ca.pem

sources:
  - name: luna-payments
    type: pkcs11
    module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
    token_label: payments-partition
    pin_vault: secret/data/keycensus/luna-payments#pin
  - name: ctm-prod
    type: ciphertrust
    url: https://ctm.example.com
    username: keycensus
    password_vault: secret/data/keycensus/ctm-prod#password
```

### One-time setup

A Vault administrator runs [`deploy/vault/keycensus-approle.sh`](../deploy/vault/keycensus-approle.sh). It
writes the [`keycensus-secrets`](../deploy/vault/keycensus-secrets.hcl) policy (read on
`secret/data/keycensus/*`, nothing else), creates the role with 20-minute tokens, and writes `role-id` and a
response-wrapped `secret-id.wrapped`:

```
VAULT_ADDR=https://vault.example.com:8200 VAULT_TOKEN=... ./deploy/vault/keycensus-approle.sh
CIDR=10.20.0.0/24 POLICIES=keycensus-secrets,keycensus ./deploy/vault/keycensus-approle.sh
```

`CIDR` binds both the secret ID and the tokens to the scanner's network, so a copied secret ID is useless
elsewhere. The AppRole token is only used to read credentials: a `vault` source that inventories this same
Vault still needs its own `token` reference (`token_env`, `token_file`, or a `token_vault` path holding a
token with the [`keycensus-policy.hcl`](../deploy/vault/keycensus-policy.hcl) policy). Then store the credentials:

```
vault kv put secret/keycensus/luna-payments pin=...
vault kv put secret/keycensus/ctm-prod password=...
```

### How keycensus uses the secret ID

* With `secret_id_wrapped: true` the file holds a wrapping token, not the secret ID. keycensus unwraps it at
  its first login (`sys/wrapping/unwrap`), keeps the secret ID in memory for later logins, and never writes
  it anywhere. A wrapping token works once and expires after its TTL (10 minutes by default), so whoever
  delivers it (a deployment pipeline, a configuration management run) delivers a fresh one at each start. If
  the unwrap fails because the token was already used, someone else may have unwrapped it: treat that as an
  incident.
* Without wrapping, the file holds the secret ID itself. Keep it `0400` and owned by the keycensus user.
* Tokens are renewed by logging in again: at 80% of the token's lease, or once if Vault answers 403 because
  the token was revoked. A long-running `keycensus serve` keeps working across token expiry as long as the
  secret ID is valid (`secret_id_ttl`, 30 days in the setup script; `secret_id_num_uses=0`).
* `keycensus doctor` names the fix when a login or a read fails: a role or secret ID that Vault refuses, a
  used wrapping token, or a path the policy does not allow.

## Other ways to log in to Vault

```yaml
secrets:
  vault: {url: https://vault.example.com:8200, auth: kubernetes, role: keycensus}   # in Kubernetes
```

In Kubernetes, use `auth: kubernetes`: the pod's service account token is the credential, nothing needs
delivering, and the Helm chart sets it up ([HELM.md](HELM.md)). With Vault Agent on the host, let the agent
handle AppRole and point keycensus at the token it writes: `auth: token` with `token_file:
/run/vault-agent/token`. keycensus reads the file again if Vault rejects the token, so the agent's rotation is
picked up. `auth: token` with `token_env: VAULT_TOKEN` is the simplest and fits a one-off scan from a shell.

## Other secret stores

`*_aws_secret`, `*_azure_secret` and `*_gcp_secret` use the cloud SDK's default credentials (an instance role,
a managed identity, workload identity), so on a cloud VM nothing needs delivering at all. Their settings sit
next to Vault's:

```yaml
secrets:
  aws: {region: us-east-1, profile: secrets}
  azure: {}
  cache_seconds: 300
```

## Beyond sources

The same options work wherever keycensus needs a credential of its own: `token_*` or `password_*` in the
`tickets:` block for Jira or ServiceNow ([TICKETS.md](TICKETS.md)), and the `serve:` and `signing:` blocks.

## What keycensus checks when it loads the config

* `auth` is `token`, `approle` or `kubernetes`.
* AppRole has a role ID source, and its secret ID comes from `secret_id_env` or `secret_id_file`. A
  `secret_id:` written in the config file is refused.
* `secret_id_wrapped` has a file or variable to read the wrapping token from.
