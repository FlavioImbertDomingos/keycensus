# Atalla: what keycensus needs on the host port

The Atalla host port has no login. What a client may do is set by the security policy that the security
administrators load from the Secure Configuration Assistant (SCA). keycensus sends only read-only
commands:

| Command | Used for | If the policy refuses it |
|---|---|---|
| `9A ID` | product, software version, serial | the unit is reported without them |
| `9A KEY` | MFK and pending MFK check digits | the unit fails: nothing to inventory |
| `9A CRYPTO` | self test result | the self test is not reported |
| `7E` | check digits of each AKB in `key_inventory`, with `reconcile: true` | every key shows as rejected on that unit |

keycensus never sends a command that creates, translates, imports or exports a key.

1. Let the scanner reach the host port (7000 by default) from where it runs. Use TLS on the host port
   (`tls: true`) with the HSM's CA in `ca_file`; if the port asks for a client certificate, give one
   issued for keycensus (`client_cert`, `client_key`) so its connections are told apart in the HSM's log.
2. Ask the security administrators to allow `9A` and `7E` for that client in the security policy.
3. Put the MFK check digits from the ceremony record in `expect_mfk_check`.
4. Export the key inventory (`name`, `akb`, `check_digits`, plus owner and partner if you have them) from
   the key database to a file only the scanner can read, and point `key_inventory` at it.
5. Run `keycensus doctor -c keycensus.yml`.
