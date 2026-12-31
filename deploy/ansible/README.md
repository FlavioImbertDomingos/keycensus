# Scanning every kind of device with Ansible

Run keycensus across your estate from your own computer, with one inventory and one command. Nothing stays
installed on any device, and keycensus only reads: no key, certificate or setting is changed.

| Kind of device | Inventory group | How it is scanned |
|---|---|---|
| Linux servers | `keycensus_linux` | Over SSH: the keycensus binary is copied into a temporary folder (downloaded and checked against the release's SHA256SUMS, or copied from your computer), run with sudo, and the folder removed |
| Windows servers | `keycensus_windows` | Over WinRM or OpenSSH: keycensus is installed with pip into a temporary virtual environment, run, and the folder removed. Needs Python 3.11 or later on the server |
| F5 BIG-IP, NetScaler | `keycensus_f5`, `keycensus_netscaler` | From your computer, over iControl REST and NITRO, with a read-only account. Nothing runs on the appliance |
| IPsec VPN gateways, OPC UA servers | `keycensus_vpn`, `keycensus_opcua` | From your computer: the IKEv2 or OPC UA handshake, before any login |
| Cloud key stores, Kubernetes, Vault, HSMs, Terraform plans | `keycensus_local_sources` | From your computer, with your usual login, as keycensus sources |
| Every server, from outside | (automatic) | TLS and SSH as the internet sees them: key exchange (classical, hybrid or ML-KEM), versions accepted, certificates |

Each Linux and Windows server gets its own report. What is scanned from your computer gets one more, and a
last step reads all the parts back as one inventory, so there is a single report for the whole estate.

## Set up once

```bash
pipx install ansible-core      # or: brew install ansible
brew install flavioimbertdomingos/keycensus/keycensus   # for the parts scanned from your computer
# or: pipx install "keycensus[aws,azure,gcp,kubernetes]" for the cloud and Kubernetes sources
ansible-galaxy collection install -r requirements.yml    # only for Windows servers
cp inventory.example.ini inventory.ini                     # then list your devices in it
```

## Run it

```bash
ansible-playbook -i inventory.ini scan.yml --ask-become-pass   # leave out --ask-become-pass if sudo needs no password
open keycensus-results/all/report.html
```

| Results | What is in them |
|---|---|
| `keycensus-results/<server>/` | Inside one server: certificates, keys and SSH keys on disk, the TLS library in each program and Docker image, and on Windows the certificate stores |
| `keycensus-results/here/` | Everything scanned from your computer: the servers from outside, the appliances, VPN gateways, OPC UA servers and `keycensus_local_sources` |
| `keycensus-results/all/` | All of it as one inventory and report (`keycensus merge`) |

Each folder holds `report.html`, `inventory.json`, `inventory.csv` and `cbom.json`. Run one part with
`--tags linux`, `windows`, `here` or `combine`.

## The inventory

```ini
[keycensus_linux]
www.example.com ansible_user=deploy
api.example.com ansible_user=deploy ansible_port=2222 keycensus_public_tls='["api.example.com:443","api.example.com:8443"]'

[keycensus_windows]
web01.corp.example.com

[keycensus_windows:vars]
ansible_connection=winrm
ansible_winrm_transport=kerberos

[keycensus_f5]
bigip-dc1.example.com keycensus_username=keycensus-auditor keycensus_password_env=F5_PASSWORD

[keycensus_netscaler]
adc-dc1.example.com

[keycensus_vpn]
vpn.example.com
```

The outside scan probes each Linux server's name on port 443 and its SSH port (`ansible_port`, 22 unless
given). `keycensus_public_tls` replaces the TLS endpoints for any host, Windows servers and appliances
included (for example the virtual servers a BIG-IP publishes).

### Appliance passwords

An appliance's password reaches keycensus as an environment variable, set only for the scan, and the config
file names the variable, never the value. There are two ways to give it.

Keep it in the inventory as `keycensus_password`, encrypted with Ansible Vault, and the playbook sets
`KEYCENSUS_PASSWORD_<HOST>` from it:

```bash
ansible-vault encrypt_string 'the-password' --name keycensus_password >> host_vars/adc-dc1.example.com.yml
ansible-playbook scan.yml --ask-vault-pass
```

Or export it yourself and name the variable with `keycensus_password_env`, as for the BIG-IP above.

`keycensus_url` sets the management address (default `https://<host>`), `keycensus_username` the account
(default `keycensus`), and `keycensus_verify_tls` a CA file, or `false` for a self-signed management
certificate. The accounts each appliance needs are in [docs/PERMISSIONS.md](../../docs/PERMISSIONS.md): the
Auditor role on a BIG-IP, a system user bound to the read-only command policy on a NetScaler.

### Cloud, Kubernetes and everything else with an API

List them as keycensus sources in `keycensus_local_sources`, in `group_vars/all.yml`
([group_vars.example.yml](group_vars.example.yml) has one of each). They run from your computer with the
login you already use (`aws sso login`, `az login`, `gcloud auth application-default login`, your
kubeconfig), and any source in [docs/COLLECTORS.md](../../docs/COLLECTORS.md) works.

## Settings

Set them in the inventory, with `-e`, or in `group_vars/`.

| Setting | Default | What it does |
|---|---|---|
| `keycensus_version` | the latest release when this file was written | The release the Linux binary and the Windows pip install use |
| `keycensus_binary_src` | empty | Linux: a keycensus binary on your computer to copy instead of downloading |
| `keycensus_files_paths` | `/etc/ssl`, `/etc/pki`, `/etc/letsencrypt`, `/etc/ssh`, web server configs, `/root`, `/home`, `/opt`, `/srv`, those that exist | Linux: folders searched for certificates, keys, keystores and SSH keys. A folder you list yourself is reported when it is not there |
| `keycensus_lib_paths` | `/usr/lib`, `/usr/lib64`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/lib` | Linux: programs and libraries, for the TLS library each carries |
| `keycensus_scan_images` | `true` | Linux: add every local Docker image |
| `keycensus_tls_endpoints` | none | Linux: TLS services to probe from inside the server, such as `127.0.0.1:8443` |
| `keycensus_extra_sources` | none | Linux: more keycensus sources to run on the server |
| `keycensus_windows_python` | `["py", "-3"]` | Windows: how to start Python 3.11 or later |
| `keycensus_windows_wheel_src`, `keycensus_windows_pip_args` | empty | Windows: a keycensus wheel to copy from your computer, and pip options such as your own index, for servers that cannot reach PyPI |
| `keycensus_windows_stores` | LocalMachine My, WebHosting, Root, CA, AuthRoot, CurrentUser My | Windows: certificate stores |
| `keycensus_windows_files_paths` | `C:\ProgramData`, `C:\inetpub`, `C:\Users` | Windows: folders searched for keys, certificates and keystores |
| `keycensus_windows_lib_paths` | `C:\Program Files`, `C:\Program Files (x86)` | Windows: programs, for the TLS library each ships |
| `keycensus_windows_tls_endpoints`, `keycensus_windows_extra_sources` | none | Windows: as for Linux |
| `keycensus_local_sources` | none | Sources scanned from your computer |
| `keycensus_formats` | `json`, `cbom`, `csv`, `html` | The reports written and fetched. Keep `json` for the combined report |
| `keycensus_results_dir` | `keycensus-results` next to the playbook | Where the results land |
| `keycensus_keep_on_host` | `false` | Leave the temporary folder on each server, to look at the config or rerun by hand |

## If it stops

- "No inventory was parsed": pass `-i inventory.ini`, as above. Ansible ignores the `ansible.cfg` here when
  everyone can write to this folder; `chmod o-w .` fixes that.
- A site served under another name than the server's (`example.com` on a server listed as `example.app`) is not
  probed by default: list both in `keycensus_public_tls`.

## Reading the results

For post-quantum readiness, look first at:

- `quantum-vulnerable-key-exchange` and `hybrid-key-exchange` on TLS, SSH and IKEv2: whether the key exchange
  already uses ML-KEM,
- `crypto-library-no-pq-hybrid` and `crypto-library-pq-not-default` on programs and images: whether their TLS
  library can offer hybrid key exchange (OpenSSL from 3.5, Go from 1.24). A library inside a Docker image is
  yours to fix by rebuilding the image; one in the system folders is the OS vendor's,
- RSA and elliptic-curve keys and certificates, on disk, in the Windows stores and on the appliances.

`keycensus pqc-plan` on `keycensus-results/all/inventory.json` ranks applications in migration order
([docs/PQC-TIMELINE.md](../../docs/PQC-TIMELINE.md)).

## What CI checks

On every pull request: `ansible-lint` on the playbook; the Linux, from-here and combine plays against the
runner, with a mock BIG-IP that checks the password arrived through the environment and no file holds it;
and on a Windows runner, the Windows role's steps (virtual environment, install, config, scan, clean up) as
the role runs them. The WinRM connection itself is not part of CI.
