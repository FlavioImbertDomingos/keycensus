# KeyCensus training 4: Cloud key services

Inventory AWS KMS, Azure Key Vault and Managed HSM, and Google Cloud KMS with KeyCensus: one account at a time, or every account, subscription and project in the organization, with least-privilege roles for each.

## Welcome

Screen: `01-title.png`

Cloud key services hold a large share of most organizations' keys, spread across many accounts, subscriptions and projects. This episode shows how KeyCensus reads AWS KMS, Azure Key Vault and Google Cloud KMS, first for one account, then for every account in the organization.

## AWS KMS

Screen: `02-aws-doc.png`

Start with AWS. For one account and region, give the region and, optionally, a profile; the normal AWS credential chain does the rest. AWS-managed keys, the ones named aws slash something, are left out unless you ask for them. The IAM permissions are five read actions: list keys, describe key, get rotation status, list aliases and list tags. From each key KeyCensus reads the key spec, usage, state, origin, creation date, rotation status and tags. Keys in a CloudHSM key store are marked hardware-backed, and imported key material is marked exportable, because a copy exists outside AWS.

Screen: `03-aws-assets.png`

These are the demo's keys from the AWS emulator: AES keys with and without rotation, a disabled key, an HMAC key, and RSA and elliptic-curve keys, which are quantum-vulnerable. The RSA-4096 key encrypts data, so it is first in line for the post-quantum move. The used-by column comes from the applications in the config, matched here by the app tag on each key.

## Every AWS account

Screen: `04-aws-org-doc.png`

For a whole AWS organization, set organization true and regions all. Run it from the management account or a delegated administrator. KeyCensus lists the active accounts, assumes a read-only member role in each one, and lists the regions enabled in each. Every asset records its account and region. An account whose role is missing is logged and skipped, and doctor reports it as a gap, so one forgotten account does not hide the other forty.

Screen: `05-aws-role.png`

The member role is ready to deploy with a CloudFormation StackSet, from the deploy folder. It trusts only the scanner's account and grants only the KMS read actions. The scanner's own policy, in the same folder, adds the organization listing and the permission to assume that role.

## Azure Key Vault

Screen: `06-azure-doc.png`

Azure next. One source can read one Key Vault or one Managed HSM. Authentication defaults to DefaultAzureCredential, so a managed identity, a workload identity or an az login all work; in CI you can pass a bearer token instead. The permissions are list and get on keys and certificates, and get on rotation policies. The key type tells KeyCensus whether a key is HSM-backed: RSA-HSM and EC-HSM are, and everything on a Managed HSM is. A rotation policy with a rotate action counts as rotation enabled.

## Every Azure vault

Screen: `07-azure-sub-doc.png`

To read every vault, drop the vault URL and set discover true. KeyCensus lists the enabled subscriptions it can see, finds every Key Vault and Managed HSM in each one, and scans each vault as if it had its own entry. Assets record their subscription, resource group and vault. A vault it cannot read is logged and skipped. The custom reader role in the deploy folder is easiest to assign at a management group, so new subscriptions are covered automatically.

Screen: `08-azure-rbac-doc.png`

Include RBAC, which is on by default, records which identities may use which key. Azure has three authorization models and KeyCensus reads whichever a vault uses: role assignments on an RBAC vault, access policies on an older vault, and local RBAC on a Managed HSM. That fills the used-by column and lets applications be linked automatically. With a raw token instead of the default credential, the management plane needs a second token, because one token is never valid for two audiences.

## Google Cloud KMS

Screen: `09-gcp-doc.png`

Google Cloud KMS works the same way. One project, all locations by default, with Application Default Credentials. Each crypto key is one asset, described by its primary version. The protection level says software, HSM or external: HSM keys are marked hardware-backed, and external keys exportable, because the material lives outside Google. A rotation period means rotation is on; Google has no automatic rotation for asymmetric keys, so for those it is left unknown.

Screen: `10-gcp-proj-doc.png`

With discover true, KeyCensus searches for every project the identity can see, optionally narrowed by a query such as a folder. Bind the custom viewer role from the deploy folder at the organization or a folder: seven permissions, no key use and no key material. Projects that never enabled the Cloud KMS API hold no keys and are skipped quietly.

Screen: `11-cloud-notes.png`

A few details apply to every cloud. Keys the provider manages for its own services are the provider's to replace, and their findings are listed apart from yours. Hardware facts come from the provider: AWS documents KMS as running on FIPS-validated modules, so its keys are marked validated, but the API does not give the certificate, so add it with the fips evidence option if your assessor asks. A multi-region AWS key appears once, with each region as a place it lives. And coverage is tracked at every level, so a subscription or region you cannot read shows up as a gap.

## Summary

Screen: `12-summary.png`

To remember: begin with one account, and once doctor reports it complete, switch on organization or discovery mode. The least-privilege roles are in the deploy folder for each cloud. The cloud audit logs can also tell you who actually used each key, which episode ten covers. Next episode: certificates, network endpoints, load balancers and Kubernetes.
