#!/bin/sh
# One-time setup, by a Vault administrator, of the identity keycensus acts under (docs/ACTIONS.md):
#   - an AWS secrets engine role that assumes KeycensusActions for 15 minutes
#   - a Kubernetes secrets engine role that issues 10-minute tokens for the keycensus-actions service account
#   - the keycensus-actions policy and an AppRole of its own, separate from the scanning AppRole
#
#   VAULT_ADDR=https://vault.example.com:8200 VAULT_TOKEN=... \
#   ACTIONS_ROLE_ARN=arn:aws:iam::111122223333:role/KeycensusActions \
#   K8S_HOST=https://k8s.example.com:6443 K8S_CA=ca.pem K8S_JWT=vault-sa-token NAMESPACES=payments \
#   ./keycensus-actions.sh
#
# Then point the actions: block at it:
#
#   actions:
#     vault: {url: https://vault.example.com:8200, auth: approle, role_id_file: /etc/keycensus/actions-role-id,
#             secret_id_file: /run/keycensus/actions-secret-id.wrapped, secret_id_wrapped: true}
#     aws-kms-enable-rotation: {credentials_vault: aws/creds/keycensus-actions}
#     cert-manager-renew: {token_vault: kubernetes/creds/keycensus-renew, server: https://k8s.example.com:6443,
#                          ca_file: /etc/keycensus/k8s-ca.pem, namespaces: [payments]}
set -eu
here=$(dirname "$0")
OUT=${OUT:-.}
WRAP_TTL=${WRAP_TTL:-10m}

if [ -n "${ACTIONS_ROLE_ARN:-}" ]; then
  vault secrets list -format=json | grep -q '"aws/"' || vault secrets enable aws
  vault write aws/roles/keycensus-actions credential_type=assumed_role role_arns="$ACTIONS_ROLE_ARN" \
    default_sts_ttl=15m max_sts_ttl=15m
fi
if [ -n "${K8S_HOST:-}" ]; then
  vault secrets list -format=json | grep -q '"kubernetes/"' || vault secrets enable kubernetes
  vault write kubernetes/config kubernetes_host="$K8S_HOST" kubernetes_ca_cert=@"$K8S_CA" \
    service_account_jwt=@"$K8S_JWT"
  vault write kubernetes/roles/keycensus-renew allowed_kubernetes_namespaces="${NAMESPACES:-payments}" \
    service_account_name=keycensus-actions token_default_ttl=10m token_max_ttl=10m
fi
vault policy write keycensus-actions "$here/keycensus-actions.hcl"
vault auth list -format=json | grep -q '"approle/"' || vault auth enable approle
vault write auth/approle/role/keycensus-actions token_policies=keycensus-actions token_ttl=10m token_max_ttl=20m \
  secret_id_ttl=720h
vault read -field=role_id auth/approle/role/keycensus-actions/role-id > "$OUT/actions-role-id"
vault write -f -wrap-ttl="$WRAP_TTL" -field=wrapping_token auth/approle/role/keycensus-actions/secret-id \
  > "$OUT/actions-secret-id.wrapped"
chmod 0400 "$OUT/actions-role-id" "$OUT/actions-secret-id.wrapped"
echo "wrote $OUT/actions-role-id and $OUT/actions-secret-id.wrapped"
