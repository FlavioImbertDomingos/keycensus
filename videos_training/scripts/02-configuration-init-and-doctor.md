# KeyCensus training 2: Configuration, init and doctor

How the KeyCensus configuration file is laid out, how sources and credentials are written, how applications are declared, and how keycensus init, validate and doctor get every source to complete.

## Welcome

Screen: `01-title.png`

In this episode you will write a KeyCensus configuration. We will look at how the file is laid out, set one up with keycensus init, check it with validate, and use doctor to find out exactly what a source could not reach and how to fix it.

## The file

Screen: `02-blocks.png`

The configuration is one YAML file. Only the sources block is required. Policy names the policy pack, which is default unless you point at your own file. Secrets configures where credential references are fetched from. Applications, cmdb and usage describe who owns and uses each key. Serve, audit and signing set up the web server and tamper-evident records. Notifications and changes control alerting, and tickets connects Jira or ServiceNow. This episode covers sources, policy, secrets and applications; the rest each have their own place later in the series.

## Source types

Screen: `03-collectors.png`

keycensus collectors lists every source type this version knows, twenty-three names for twenty-two kinds of source, because files and pem are the same one. The type you put in the config file must be one of these.

## keycensus init

Screen: `04-init.png`

The quickest way to a working file is keycensus init. It asks which source types you want, then asks for each setting with a sensible default in brackets. Here we set up one files source, called payments-certs, that reads a folder of certificates. Init writes the file and then runs doctor on it straight away, so you know each source works before your first scan. Without the no-scan flag it would run that first scan too.

Screen: `05-init-file.png`

This is what init wrote. A comment says where to find every setting of every source type: the example configuration in the repository. Then the policy, and the source, with its name, its type and its one option. If a source needs a credential, init writes the name of an environment variable, never the value.

## Anatomy of a source

Screen: `06-source-anatomy.png`

A fuller source looks like this one, a Thales Luna HSM partition over PKCS#11. Every source has a name and a type. The name is yours to choose; it appears on every asset the source finds, so pick something a colleague will recognise, like luna-payments. The other options belong to the type. Here, the vendor's PKCS#11 library, the partition label, and where the PIN comes from.

Screen: `07-source-common.png`

Some options are facts only you know. Hardware backed and FIPS validated tell KeyCensus that the keys live in a validated module; it will not claim a FIPS level it cannot back with a certificate number. Then three options that every source accepts. Tags are added to every asset the source finds; use them for site, owner or environment. pci_scope true says every asset from this source is in PCI DSS scope. And pci_scope_endpoints, not shown here, takes a list of patterns for sources where only some endpoints carry card data. Episode ten covers PCI scope in full.

## Credentials

Screen: `08-secrets.png`

Every option that holds a credential, a PIN, a password, a token or a client secret, can point somewhere instead of holding the value. Add underscore file for a file, underscore env for an environment variable, underscore vault for a Vault KV path, or the AWS, Azure or Google secret manager suffixes. They are checked in this order and the first one present wins. An inline value works but is the last resort. Values are never logged, and the audit log records only the reference, so you can show an assessor which credential a scan used without showing the credential.

Screen: `09-secrets-block.png`

The secret stores themselves are configured once, at the top of the file, and only the ones you reference are contacted. For Vault on a VM or a CI runner, AppRole is the usual choice: a role ID, and a secret ID delivered as a response-wrapped token, which is exchanged for a short-lived Vault token that can only read the KeyCensus secrets. Inside Kubernetes, use Vault's Kubernetes auth instead. The SECRETS document in the repository has the one-time setup script.

## Applications

Screen: `10-applications.png`

The applications block says which application uses which key. Each entry can point at the application's software bill of materials, in CycloneDX or SPDX, which gives its name and version. Owner names the team. The uses list holds selectors: by source and name pattern, by tag, by kind, or by the principal that is allowed to use the key. KeyCensus also links keys automatically when a KMS grant or a Vault policy names the application. Keys nobody claims get an unlinked-asset finding, so you can see what has no owner. Episode ten goes deeper into linking and the CMDB.

## validate

Screen: `11-validate.png`

Before a scan, validate checks the file parses and every source type is known, without contacting anything. It also loads the policy pack and prints its version. In the second file, a typo in f5-bigip gets a question mark and an error, so a CI job that runs validate on every change to the config catches it before the nightly scan does.

## doctor

Screen: `12-doctor.png`

Doctor is the command you will use most while setting up. It runs each source and explains the result. Here the Vault token can read Transit but not the PKI mount. The source is partial: two mounts expected, one scanned, one denied. KeyCensus never reports a partial source as complete, and never treats what it could not see as deleted.

Screen: `13-doctor-fix.png`

Under denied, doctor names the mount and the exact error Vault returned. It says what that means: assets in that part were not inventoried, and ones seen in earlier scans are carried forward as not observed, with their findings still open. Then the fix: the capability to add, and the file in the repository that already has the right policy.

Screen: `14-doctor-optional.png`

Optional permissions are reported apart. Listing Vault's ACL policies is not needed to inventory keys, but without it KeyCensus cannot say which policy grants which key, so the used-by column is empty. Again, doctor gives the one line to add. Doctor exits with code 2 when a source failed and 6 when one was partial, and scan has the same check as require-complete, so automation can refuse an incomplete inventory.

Screen: `15-doctor-modes.png`

Doctor works three ways. With a config file it runs the sources now. With an inventory file from an earlier scan, it explains that scan without touching anything, which is handy when the scan ran in a pipeline or on another host. And with source and json flags it checks one source and prints a result another tool can read.

## Summary

Screen: `16-summary.png`

To sum up. A config file lists sources, picks a policy, refers to credentials without holding them, and says which application uses which key. Run validate on every change, and doctor until every source says complete. Every setting of every source type is in the example configuration file. In the next three episodes we go through the sources one family at a time, starting with HSMs and key managers.
