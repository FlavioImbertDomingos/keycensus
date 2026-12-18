"""Episode 4: cloud key services (aws-kms, azure-keyvault, gcp-kms)."""

from common import EPISODES, REPO, REPORT, Screens, lines_of, seg, write_episode

EP = "04"
s = Screens(EPISODES / EP / "screens", EP, "Episode 4 · Cloud key services")
S = []
COL = REPO / "docs/COLLECTORS.md"

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 4",
            "Cloud key services",
            "AWS KMS, Azure Key Vault and Managed HSM, Google Cloud KMS: one account, or the whole organization.",
        ),
        """Cloud key services hold a large share of most organizations' keys, spread across many accounts,
             subscriptions and projects. This episode shows how KeyCensus reads AWS KMS, Azure Key Vault and
             Google Cloud KMS, first for one account, then for every account in the organization.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(COL, "## `aws-kms`", upto="### Every account", name="aws-doc"),
        """Start with AWS. For one account and region, give the region and, optionally, a profile; the
             normal AWS credential chain does the rest. AWS-managed keys, the ones named aws slash something,
             are left out unless you ask for them. The IAM permissions are read actions only: list keys,
             describe key, get rotation status, list aliases and list tags. From each key KeyCensus reads the
             key spec, usage, state, origin, creation date, rotation status and tags. Keys in a CloudHSM key
             store are marked hardware-backed, and imported key material is marked exportable, because a copy
             exists outside AWS.""",
        "AWS KMS",
    )
)

S.append(
    seg(
        s.report(
            REPORT,
            "#q",
            height=760,
            name="aws-assets",
            width=1250,
            js="document.getElementById('q').value='fake-aws';filterRows()",
        ),
        """These are the demo's keys from the AWS emulator: AES keys with and without rotation, a disabled
             key, an HMAC key, and RSA and elliptic-curve keys, which are quantum-vulnerable. The RSA-4096 key
             encrypts data, so it is first in line for the post-quantum move. The used-by column comes from the applications in the config, matched here by
             the app tag on each key.""",
    )
)

S.append(
    seg(
        s.doc(COL, "### Every account and region", name="aws-org-doc"),
        """For a whole AWS organization, set organization true and regions all. Run it from the
             management account or a delegated administrator. KeyCensus lists the active accounts, assumes a
             read-only member role in each one, and lists the regions enabled in each. Every asset records its
             account and region. An account whose role is missing is logged and skipped, and doctor reports it
             as a gap, so one forgotten account does not hide the other forty.""",
        "Every AWS account",
    )
)

S.append(
    seg(
        s.file(
            "deploy/aws/keycensus-member-role.yaml",
            lines_of(REPO / "deploy/aws/keycensus-member-role.yaml", 1, 40),
            name="aws-role",
            font=22,
            src="deploy/aws/keycensus-member-role.yaml",
        ),
        """The member role is ready to deploy with a CloudFormation StackSet, from the deploy folder. It
             trusts only the scanner's account and grants only the KMS read actions. The scanner's own policy,
             in the same folder, adds the organization listing and the permission to assume that role.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `azure-keyvault`", upto="### Every subscription", name="azure-doc"),
        """Azure next. One source can read one Key Vault or one Managed HSM. Authentication defaults to
             DefaultAzureCredential, so a managed identity, a workload identity or an az login all work; in CI
             you can pass a bearer token instead. The permissions are list and get on keys and certificates,
             and get on rotation policies. The key type tells KeyCensus whether a key is HSM-backed: RSA-HSM
             and EC-HSM are, and everything on a Managed HSM is. A rotation policy with a rotate action counts
             as rotation enabled.""",
        "Azure Key Vault",
    )
)

S.append(
    seg(
        s.doc(COL, "### Every subscription", name="azure-sub-doc"),
        """To read every vault, drop the vault URL and set discover true. KeyCensus lists the
             enabled subscriptions it can see, finds every Key Vault and Managed HSM in each one, and scans each
             vault as if it had its own entry. Assets record their subscription, resource group and vault. A
             vault it cannot read is logged and skipped. The custom reader role in the deploy folder is easiest
             to assign at a management group, so new subscriptions are covered automatically.""",
        "Every Azure vault",
    )
)

S.append(
    seg(
        s.doc(COL, "### Azure RBAC consumers", name="azure-rbac-doc"),
        """Include RBAC, which is on by default, records which identities may use which key. Azure has three
             authorization models and KeyCensus reads whichever a vault uses: role assignments on an RBAC vault,
             access policies on an older vault, and local RBAC on a Managed HSM. That fills the used-by column
             and lets applications be linked automatically. With a raw token instead of the default
             credential, the management plane needs a second token, because one token is never valid for two
             audiences.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `gcp-kms`", upto="### Every project", name="gcp-doc"),
        """Google Cloud KMS works the same way. One project, all locations by default, with Application
             Default Credentials. Each crypto key is one asset, described by its primary version. The
             protection level says software, HSM or external: HSM keys are marked hardware-backed, and external
             keys exportable, because the material lives outside Google. A rotation period means rotation is on;
             Google has no automatic rotation for asymmetric keys, so for those it is left unknown.""",
        "Google Cloud KMS",
    )
)

S.append(
    seg(
        s.doc(COL, "### Every project", upto="## `ciphertrust`", name="gcp-proj-doc"),
        """With discover true, KeyCensus searches for every project the identity can see, optionally
             narrowed by a query such as a folder. Bind the custom viewer role from the deploy folder at the
             organization or a folder: read permissions only, no key use and no key material. Projects that never
             enabled the Cloud KMS API hold no keys and are skipped quietly.""",
    )
)

S.append(
    seg(
        s.points(
            "Cloud details that matter",
            [
                "Provider-managed keys (AWS-managed, Google-managed) are <b>the provider's to fix</b>: findings say so",
                "FIPS: AWS KMS keys are marked validated; add <code>fips_evidence</code> for the certificate number",
                "A multi-region AWS key in three regions is <b>one asset with three places</b>",
                "Coverage is per account, subscription, project, region and vault: a denied one is a gap, never silence",
            ],
            name="cloud-notes",
        ),
        """A few details apply to every cloud. Keys the provider manages for its own services are the
    provider's to replace, and their findings are listed apart from yours. Hardware facts come from the
    provider: AWS documents KMS as running on FIPS-validated modules, so its keys are marked validated, but
    the API does not give the certificate, so add it with the fips evidence option if your assessor asks. A multi-region AWS key appears once, with each region as a place it lives. And
    coverage is tracked at every level, so a subscription or region you cannot read shows up as a gap.""",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "Start with one account; switch to <code>organization: true</code> or <code>discover: true</code> when doctor is clean",
                "Deploy the roles in <code>deploy/aws</code>, <code>deploy/azure</code>, <code>deploy/gcp</code>",
                "Cloud audit logs (CloudTrail, Key Vault, Cloud Audit Logs) add <b>who really used</b> each key: episode 10",
                "Next: certificates, network endpoints, load balancers and Kubernetes",
            ],
            name="summary",
        ),
        """To remember: begin with one account, and once doctor reports it complete, switch on organization or
    discovery mode. The least-privilege roles are in the deploy folder for each cloud. The cloud audit logs
    can also tell you who actually used each key, which episode ten covers. Next episode: certificates,
    network endpoints, load balancers and Kubernetes.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "cloud-key-services",
        "title": "KeyCensus training 4: Cloud key services",
        "description": (
            "Inventory AWS KMS, Azure Key Vault and Managed HSM, and Google Cloud KMS with KeyCensus: one "
            "account at a time, or every account, subscription and project in the organization, with "
            "least-privilege roles for each."
        ),
        "links": ["Permissions: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/PERMISSIONS.md"],
    },
    S,
)
