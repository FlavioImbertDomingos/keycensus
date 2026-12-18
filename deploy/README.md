# Least-privilege kits

Ready-to-deploy permissions for every source keycensus reads. Each grants listing and metadata reads
only: no key use, no export, no secret values (except the credentials keycensus itself needs, and
Kubernetes secrets, whose values RBAC cannot separate from their metadata).

| Path | For | What it is |
|---|---|---|
| `aws/keycensus-member-role.yaml` | `aws-kms` with `organization: true` | CloudFormation role for every member account; deploy with a StackSet |
| `aws/keycensus-scanner-policy.json` | `aws-kms` | IAM policy for the identity keycensus runs as: list accounts, assume the member role, read KMS in its own account |
| `azure/keycensus-reader-role.json` | `azure-keyvault` | Custom role: list subscriptions and vaults, read key/certificate metadata, rotation policies and role assignments |
| `azure/README.md` | `azure-keyvault` | Access-policy vaults, Managed HSM local RBAC, the built-in alternative |
| `gcp/keycensus-kms-viewer-role.yaml` | `gcp-kms` | Custom role: seven read permissions, bound at the organization or a folder |
| `vault/keycensus-policy.hcl` | `vault`, and `*_vault` secret references | Vault policy and a Kubernetes auth role example |
| `ad/README.md` | `adcs` | Checklist for the LDAP account and the CA export task |
| `atalla/README.md` | `atalla` | The host-port commands keycensus sends, for the security policy, and the key inventory export |
| `f5/README.md` | `f5-bigip` | An Auditor user for iControl REST, and what each read needs |
| `netscaler/README.md` | `netscaler` | A system user with the read-only command policy, and the one extra command for certificate files |
| `windows/certstore.ps1` | `windows-certstore` with `from_file:` | The read-only PowerShell the collector runs, to run on hosts where keycensus does not: lists the stores and each private key's provider and export policy as JSON |
| `kubernetes/keycensus-reader.yaml` | `kubernetes` | Service account and ClusterRole: secrets, pods, ingresses, cert-manager resources (the Helm chart has the same as `rbac.kubernetesSource`) |

Actions after approval ([docs/ACTIONS.md](../docs/ACTIONS.md)) are the only writes, and have kits of their own,
never needed for scans:

| Path | For | What it is |
|---|---|---|
| `aws/keycensus-actions-role.yaml` | `aws-kms-enable-rotation` | CloudFormation role: describe a key, read its rotation status, turn rotation on; nothing else |
| `kubernetes/keycensus-actions.yaml` | `cert-manager-renew` | Service account, and a Role per namespace: get Certificates, update their status |
| `vault/keycensus-actions.hcl`, `vault/keycensus-actions.sh` | both | The AWS and Kubernetes secrets engine roles, the policy, and an AppRole of its own |

PKCS#11 needs a Crypto User (read) role on the partition or slot, never Crypto Officer; the
CipherTrust and KeySafe 5 collectors need a read-only API user. Details per source:
[docs/COLLECTORS.md](../docs/COLLECTORS.md) and [docs/PERMISSIONS.md](../docs/PERMISSIONS.md).
