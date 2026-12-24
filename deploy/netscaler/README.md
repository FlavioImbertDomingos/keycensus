# NetScaler: a read-only user for keycensus

keycensus only sends GET requests to NITRO: certificate-key pairs (metadata; key files are never read)
and their bindings to SSL virtual servers.

1. Create a system user and bind the built-in `read-only` command policy:

   ```
   add system user keycensus -externalAuth DISABLED
   set system user keycensus -password <password>
   bind system user keycensus read-only 100
   ```

2. Put the password where keycensus reads secrets (`password_env`, `password_file` or a secret store
   reference), never in the config file.

3. Optional, for `read_certificates: true`: the read-only policy excludes `show system file`, which NITRO's
   `systemfile` resource needs to return a certificate file. Add a policy that allows only that command
   and bind it next to read-only. Certificate files are public; key files are never requested.

   ```
   add system cmdPolicy keycensus-certfiles ALLOW "^show system file\s+.*"
   bind system user keycensus keycensus-certfiles 110
   ```

4. Run `keycensus doctor -c keycensus.yml`. It names what was refused.

| Read | NITRO resource | If refused |
|---|---|---|
| Certificate-key pairs | `sslcertkey` | the source fails |
| Bindings | `sslcertkey_sslvserver_binding` | virtual servers are missing from `used_by` |
| Certificate files | `systemfile` (`show system file`) | certificates have no fingerprint, SANs or key identifiers |
| Firmware version | `nsversion` (`show ns version`) | the firmware version and the CPE name are missing |
