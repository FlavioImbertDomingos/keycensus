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
| `ansible/` | Linux and Windows servers, load balancers, VPN gateways, cloud | One playbook run from your computer: keycensus is copied to each Linux server, or installed in a temporary environment on each Windows server, run and removed; F5, NetScaler, VPN gateways, OPC UA servers and cloud key stores are read from your computer over their APIs; every server is also scanned from outside, and all of it ends in one report ([ansible/README.md](ansible/README.md)) |
| `kubernetes/keycensus-reader.yaml` | `kubernetes` | Service account and ClusterRole: secrets, pods, ingresses, cert-manager resources (the Helm chart has the same as `rbac.kubernetesSource`) |

Every kit here is read-only. keycensus never changes a scanned system, so none grants a write; a fix keycensus
proposes is made by a person with their own credentials ([docs/PROPOSALS.md](../docs/PROPOSALS.md)).

PKCS#11 needs a Crypto User (read) role on the partition or slot, never Crypto Officer; the
CipherTrust and KeySafe 5 collectors need a read-only API user. Details per source:
[docs/COLLECTORS.md](../docs/COLLECTORS.md) and [docs/PERMISSIONS.md](../docs/PERMISSIONS.md).
