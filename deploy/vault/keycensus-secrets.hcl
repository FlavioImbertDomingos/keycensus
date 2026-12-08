# Vault policy that lets keycensus read its own credentials (HSM PINs, the CipherTrust password, the AD CS
# bind password, keystore passwords...) and nothing else. Attach it to the keycensus AppRole or Kubernetes
# role; keycensus-approle.sh does it for AppRole.
#
#   vault policy write keycensus-secrets keycensus-secrets.hcl
#
# Keep the credentials under one KV v2 prefix and reference each field from the config:
#
#   vault kv put secret/keycensus/luna-payments pin=...
#   sources:
#     - name: luna-payments
#       type: pkcs11
#       pin_vault: secret/data/keycensus/luna-payments#pin
#
# KV v2 reads go through secret/data/...; a KV v1 mount is read at its plain path (kv/keycensus/...).
# Read only: keycensus never lists, writes or deletes.

path "secret/data/keycensus/*" { capabilities = ["read"] }
