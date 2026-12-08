#!/bin/sh
# One-time AppRole setup for keycensus, run by a Vault administrator:
#   - the keycensus-secrets policy (read secret/data/keycensus/*), plus the scanning policy if keycensus also
#     inventories this Vault
#   - an AppRole whose tokens carry only those policies, live 20 minutes and can be bound to the scanner's
#     network
#   - the role ID (an identifier, not a secret) and a response-wrapped secret ID, ready for the scanner host
#
#   VAULT_ADDR=https://vault.example.com:8200 VAULT_TOKEN=... ./keycensus-approle.sh
#   CIDR=10.20.0.0/24 MOUNT=approle POLICIES=keycensus-secrets,keycensus ./keycensus-approle.sh
#
# Then, on the scanner host, put role-id and secret-id.wrapped where the config points:
#
#   secrets:
#     vault:
#       url: https://vault.example.com:8200
#       auth: approle
#       role_id_file: /etc/keycensus/role-id
#       secret_id_file: /run/keycensus/secret-id.wrapped
#       secret_id_wrapped: true
#
# A wrapping token works once and expires after WRAP_TTL. keycensus unwraps it at its first login and keeps
# the secret ID in memory for later logins; restart the process with a fresh wrapped secret ID. Without
# wrapping, drop secret_id_wrapped and deliver the plain secret ID with the same file permissions (0400, owned
# by the keycensus user).
set -eu
here=$(dirname "$0")
MOUNT=${MOUNT:-approle}
ROLE=${ROLE:-keycensus}
POLICIES=${POLICIES:-keycensus-secrets}
WRAP_TTL=${WRAP_TTL:-10m}
SECRET_ID_TTL=${SECRET_ID_TTL:-720h}
OUT=${OUT:-.}

vault auth list -format=json | grep -q "\"$MOUNT/\"" || vault auth enable -path="$MOUNT" approle
vault policy write keycensus-secrets "$here/keycensus-secrets.hcl"
case ",$POLICIES," in *,keycensus,*) vault policy write keycensus "$here/keycensus-policy.hcl" ;; esac

set -- token_policies="$POLICIES" token_ttl=20m token_max_ttl=1h secret_id_ttl="$SECRET_ID_TTL" \
  secret_id_num_uses=0
if [ -n "${CIDR:-}" ]; then
  set -- "$@" secret_id_bound_cidrs="$CIDR" token_bound_cidrs="$CIDR"
fi
vault write "auth/$MOUNT/role/$ROLE" "$@"

umask 077
vault read -field=role_id "auth/$MOUNT/role/$ROLE/role-id" > "$OUT/role-id"
vault write -f -wrap-ttl="$WRAP_TTL" -field=wrapping_token "auth/$MOUNT/role/$ROLE/secret-id" \
  > "$OUT/secret-id.wrapped"
echo "wrote $OUT/role-id and $OUT/secret-id.wrapped (unwrap within $WRAP_TTL)"
