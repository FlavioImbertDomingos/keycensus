# Policy for the keycensus actions AppRole: short-lived credentials for the two actions, and revoking
# its own leases when an action is done. Nothing else: no KV reads, no Transit, no PKI.
# Kept apart from keycensus-secrets.hcl and keycensus-policy.hcl, so scans never hold it.

# AWS secrets engine: STS credentials for the KeycensusActions role (deploy/aws/keycensus-actions-role.yaml)
path "aws/creds/keycensus-actions" {
  capabilities = ["read"]
}

# Kubernetes secrets engine: a token for the keycensus-actions service account
# (deploy/kubernetes/keycensus-actions.yaml), minutes long
path "kubernetes/creds/keycensus-renew" {
  capabilities = ["update"]
}

# Revoke a lease as soon as the action is done, instead of waiting for it to expire
path "sys/leases/revoke" {
  capabilities = ["update"]
}
