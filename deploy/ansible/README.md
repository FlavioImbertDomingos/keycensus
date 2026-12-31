# Scanning servers with Ansible

Run keycensus on your servers from your own computer, with nothing installed on them. For each server in the
inventory, the playbook:

1. checks that the server can run the keycensus binary (Linux x86_64, glibc 2.36 or later),
2. downloads the binary into a private temporary folder, checked against the release's SHA256SUMS, or copies
   it from your computer for a server with no internet access,
3. writes a config: certificates, keys and SSH keys on disk, the TLS library in each program, and every local
   Docker image,
4. scans with sudo, since private keys and Docker are readable only by root,
5. fetches the results to `keycensus-results/<server>/` on your computer,
6. removes the temporary folder, whether the scan succeeded or not.

keycensus only reads: the scan changes nothing on the server. The only things written there are the
temporary folder and its contents, and they are removed at the end.

A second play scans the servers from your computer, the way the internet sees them: the TLS key exchange
(classical, hybrid or ML-KEM), the TLS versions accepted, and the algorithms SSH offers before any login. It
needs keycensus on your computer (`brew install`, or `pipx install keycensus`).

## Run it

You need Ansible on your computer (`brew install ansible` or `pipx install ansible-core`) and an SSH login to
each server with sudo.

```bash
cd deploy/ansible
cp inventory.example.ini inventory.ini        # then put your servers in it
ansible-playbook scan.yml --ask-become-pass   # leave out --ask-become-pass if sudo needs no password
open keycensus-results/*/report.html
```

`--tags inside` scans only inside the servers, `--tags outside` only from outside.

## The inventory

```ini
[keycensus_targets]
www.example.com ansible_user=deploy
api.example.com ansible_user=deploy ansible_port=2222 keycensus_public_tls='["api.example.com:443","api.example.com:8443"]'
```

The outside scan probes each server's name on port 443, and its SSH port (`ansible_port`, 22 unless given).
`keycensus_public_tls` replaces the TLS endpoints when a server publishes more than one.

## Settings

Set them in the inventory, with `-e` on the command line, or in `group_vars/keycensus_targets.yml`.

| Setting | Default | What it does |
|---|---|---|
| `keycensus_version` | the latest release when this file was written | The release to download |
| `keycensus_binary_src` | empty | A keycensus binary on your computer to copy to each server instead of downloading |
| `keycensus_files_paths` | `/etc/ssl`, `/etc/pki`, `/etc/letsencrypt`, `/etc/ssh`, web server configs, `/root`, `/home`, `/opt`, `/srv` | Folders searched for certificates, keys, keystores and SSH keys; one that is not there is reported as not found |
| `keycensus_lib_paths` | `/usr/lib`, `/usr/lib64`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/lib` | Programs and libraries, for the TLS library each carries and whether it can do post-quantum hybrid |
| `keycensus_scan_images` | `true` | Add every local Docker image to the scan, when docker is on the server |
| `keycensus_tls_endpoints` | none | TLS services to probe from inside the server, such as `127.0.0.1:8443` for one that is not published |
| `keycensus_extra_sources` | none | More keycensus sources, as config entries: `[{name: app, type: code, paths: [/srv/app]}]` |
| `keycensus_formats` | `json`, `cbom`, `csv`, `html` | The reports written and fetched |
| `keycensus_results_dir` | `keycensus-results` next to the playbook | Where the results land on your computer |
| `keycensus_keep_on_host` | `false` | Leave the temporary folder on the server, to look at the config or rerun by hand |

The full list of sources and their settings is in [docs/COLLECTORS.md](../../docs/COLLECTORS.md).

## Reading the results

For post-quantum readiness, the findings to look at first:

- `quantum-vulnerable-key-exchange` and `hybrid-key-exchange`, on TLS and SSH: whether the key exchange
  already uses ML-KEM,
- `quantum-vulnerable-host-key`, on SSH,
- `crypto-library-no-pq-hybrid` and `crypto-library-pq-not-default`, on each program and image: whether its TLS
  library can offer hybrid key exchange (OpenSSL from 3.5, Go from 1.24). A library in a Docker image is yours
  to fix by rebuilding the image; one in the system folders is the OS vendor's,
- RSA and elliptic-curve keys and certificates.

`keycensus pqc-plan` on the fetched `inventory.json` ranks applications in migration order
([docs/PQC-TIMELINE.md](../../docs/PQC-TIMELINE.md)).
