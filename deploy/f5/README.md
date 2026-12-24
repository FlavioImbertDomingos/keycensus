# F5 BIG-IP: a read-only user for keycensus

keycensus only sends GET requests to iControl REST: certificates and keys (metadata, never key
material), SSL profiles and virtual servers.

1. Create a local user (System > Users > User List > Create), or map a remote group:
   - Role: **Auditor** (read-only, no configuration changes)
   - Partition Access: **All**, so every partition's certificates are read
   - Terminal Access: **Disabled**

   ```
   tmsh create auth user keycensus partition-access add { all-partitions { role auditor } } shell none prompt-for-password
   ```

2. Put the password where keycensus reads secrets (`password_env`, `password_file` or a secret store
   reference), never in the config file. A remote user logs in with `login_provider:` set to the
   provider's name.

3. Run `keycensus doctor -c keycensus.yml`. It names what was refused.

What each read needs:

| Read | Endpoint | If refused |
|---|---|---|
| Certificates | `GET /mgmt/tm/sys/file/ssl-cert` | the source fails |
| Keys | `GET /mgmt/tm/sys/file/ssl-key` | the source fails |
| Client SSL profiles | `GET ltm/profile/client-ssl` | virtual servers are missing from `used_by` |
| Server SSL profiles | `GET ltm/profile/server-ssl` | back-end client certificates are not linked to virtual servers |
| Virtual servers | `GET ltm/virtual` | `used_by` is empty |
| Version | `GET sys/version` | the TMOS version and the CPE name are missing |

The Auditor role can read all of them. Some older BIG-IP versions accept iControl REST only from the
Administrator role; there the login answers 401 for an Auditor. Upgrade rather than giving keycensus
Administrator.
