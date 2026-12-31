# Offline and air-gapped scans

Some hosts cannot reach anything: an air-gapped payment segment, a restricted build host, a vault server
that only takes connections from one jump box. keycensus can scan them, show that it made no network
connection while it did, and produce a signed, path-redacted result that is safe to carry out on removable
media.

```bash
keycensus scan --offline -c keycensus.yml -o out --redact-paths --redact-map ~/paths.json
keycensus verify out --public-key keycensus-signing.pub.pem --require-ml-dsa   # on the other side
```

## What `--offline` allows

Only sources that read local files:

| Source | Offline |
|---|---|
| `pem` / `files` | yes |
| `code` | yes |
| `capture`, `dependencies`, `cbom`, `terraform` | yes (packet captures and Zeek logs; lockfiles and SBOMs; CBOM files; Terraform and OpenTofu plans and state) |
| `voltage` | with `file:`, not `url:` |
| `adcs` | with `exports:` only (the `certutil -view` CSVs), no `ldap_url` |
| `crypto-libs` | with `paths:` and `image_archives:`, not `images:` (docker may contact a registry) |
| `keychain`, `windows-certstore` | yes (the local `security` command or PowerShell, or a `from_file:` export) |
| everything else (`pkcs11`, `vault`, cloud KMS, `kubernetes`, `tls`, `ssh`, `network`, `ct`, `ciphertrust`, `keysafe5`, `f5-bigip`, `netscaler`, `atalla`) | no |

`pkcs11` is refused even though it loads a local library: a network HSM's client library (Luna, nShield
Connect, CloudHSM) opens its own connections, which nothing inside Python can see or stop.

Also refused before the scan starts: a credential kept in a secret store (`*_vault`, `*_aws_secret`,
`*_azure_secret`, `*_gcp_secret`; use `*_file` or `*_env`), a key file for `signing:` kept in a secret
store, `signing.timestamp` (a timestamp authority is a network service) and `--notify`. The error lists
every problem at once.

While the scan runs, keycensus replaces Python's socket calls: any IPv4 or IPv6 connection, datagram or DNS
lookup raises an error, so a bug or a dependency that tried to reach out fails loudly instead of sending
something. Local sockets (AF_UNIX) still work. The scan ends with one of:

```
offline: no network connection or DNS lookup was attempted
offline: refused 2 network attempt(s): DNS lookup of ...; connect to ...
```

`manifest.json` records `"offline": true`.

## The proof

The guard inside Python is a safety net. The evidence is from outside the process: CI runs
[tests/integration/offline_check.sh](../tests/integration/offline_check.sh) on every change. It runs
`keycensus scan --offline` in a network namespace that has no interfaces at all (`unshare -n`), under
`strace -f -e trace=connect,sendto,sendmsg,sendmmsg`, and fails if any of those calls touched an IPv4 or
IPv6 socket. It then points the same trace at a scan of a TLS endpoint and requires the trace to show the
connection attempt, so the check is shown to catch what it is looking for.

To repeat it on your own host (Linux, as root or with sudo):

```bash
sudo unshare -n -- strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -o trace.txt \
  keycensus scan --offline -c keycensus.yml -o out
grep -E 'sa_family=AF_INET6?[,}]' trace.txt || echo "no IP traffic"
```

Python opens an IPv6 socket at start-up only to test whether the host supports IPv6 (it binds, it never
connects); that is why the check traces connections and sends, not socket creation.

## Path redaction

`--redact-paths` replaces every file system path a local source reports with `path:<16 hex>` in every output
file: inventory, CBOM, CSV, HTML report, SARIF (including its `file://` and relative URIs) and the diff. The
same path gives the same surrogate in every scan, so a redacted inventory still works as `--baseline` for
the next redacted scan, and findings such as `private-key-copied` still say which places hold the same key.

A plain SHA-256 of a guessable path (`/etc/ssl/private/server.key`) can be found by hashing candidates. Set
`KEYCENSUS_REDACT_KEY` to a secret and the surrogate becomes an HMAC-SHA-256 under it; keep the secret to
keep surrogates stable between scans. `--redact-map FILE` writes the surrogate-to-path table (mode 0600) so
your own team can map a finding back to a file; keep it out of the folder you hand over.

What is not redacted: certificate subjects and issuers, key labels, host names, file names inside keystore
aliases, and anything a non-file source reports. Redaction hides the layout of the file system, not the
inventory.

## Carrying the result out

1. Verify the keycensus binary before it goes in: the release page has a GitHub build attestation for each
   binary (`gh attestation verify keycensus-0.24.0-linux-x86_64 -R FlavioImbertDomingos/keycensus`), checked on a
   connected machine.
2. Make the signing keys on the scanning host (`keycensus keygen`), so the private key never leaves it, and
   copy out only `keycensus-signing.pub.pem`.
3. Scan with `--offline --redact-paths` and `signing:` configured. The folder gets `manifest.json`,
   `manifest.json.sig` (Ed25519) and `manifest.json.mldsa.sig` (ML-DSA-65).
4. On the other side, `keycensus verify out --public-key keycensus-signing.pub.pem --require-ml-dsa` checks
   both signatures and every file's hash.

Both signatures cover the same manifest. Ed25519 is what most tools can check today; ML-DSA-65 (FIPS 204)
keeps the record verifiable once Ed25519 signatures can be forged. A public key file with only the Ed25519
key still verifies, and says which signature it did not check.
