# Hybrid post-quantum SSH keys

Public keys and certificates only; the private keys and the CA keys were not kept.

| File | Made by |
|---|---|
| `id_mldsa44_ed25519.pub`, `ssh_host_mldsa44_ed25519_key.pub` | `ssh-keygen -t mldsa44-ed25519`, OpenSSH 10.6p1 |
| `id_mldsa44_ed25519-cert.pub` | `ssh-keygen -s ca -I deploy-cert -n deploy,git -V +52w`, OpenSSH 10.6p1, CA an ssh-mldsa44-ed25519 key |
| `id_experimental.pub` | `ssh-keygen -t mldsa44-ed25519`, OpenSSH 10.5p1 (the experimental `@openssh.com` format) |
| `id_experimental-cert.pub` | `ssh-keygen -s ca -I oldcert -n deploy`, OpenSSH 10.5p1, CA in the experimental format |
| `known_hosts`, `authorized_keys` | lines built from the keys above, plus one ssh-ed25519 host |

The certificate made by 10.6 expires on 2027-12-20; the test that reads it does not depend on its state.
