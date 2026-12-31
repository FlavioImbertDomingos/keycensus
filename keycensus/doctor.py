"""`keycensus doctor`: for each source, what it reached, what it could not, why, and what to change.

It reads the same records a scan writes (status, coverage, error) and adds a remedy to every problem: the
permission that is missing, the file in `deploy/` that grants it, or the option to change. It can run the
sources itself or read the `sources` block of an existing inventory.json, so a scan that already ran in CI
can be explained without scanning again.

Problems come in three levels:

* failed: the source produced nothing. Its assets from earlier scans are carried forward as not observed.
* gap: part of the source's scope was not scanned (a denied account, a missing export). The source is
  partial, and assets that lived in that part are carried forward.
* optional: an optional read was denied. The scan is complete, but some fields are missing (consumers,
  rotation status).
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any

from .model import GAP_DENIED, GAP_ERROR, GAP_UNAVAILABLE, SCAN_COMPLETE, SCAN_FAILED, SCAN_PARTIAL, Coverage

DEPLOY_URL = "https://github.com/FlavioImbertDomingos/keycensus/tree/main/deploy"

FAILED, GAP, OPTIONAL = "failed", "gap", "optional"

# Where the least-privilege grant for each source type lives in the repository.
FILES = {
    "vault": "deploy/vault/keycensus-policy.hcl",
    "aws-kms": "deploy/aws/keycensus-scanner-policy.json",
    "azure-keyvault": "deploy/azure/keycensus-reader-role.json",
    "gcp-kms": "deploy/gcp/keycensus-kms-viewer-role.yaml",
    "kubernetes": "deploy/kubernetes/keycensus-reader.yaml",
    "adcs": "deploy/ad/README.md",
    "f5-bigip": "deploy/f5/README.md",
    "atalla": "deploy/atalla/README.md",
    "netscaler": "deploy/netscaler/README.md",
}
AWS_MEMBER_ROLE = "deploy/aws/keycensus-member-role.yaml"
AZURE_README = "deploy/azure/README.md"

# What a source type needs when it is denied outright (401/403 on its first call).
CREDENTIALS = {
    "vault": "a token whose policy is keycensus-policy.hcl: read on sys/mounts, list and read on the Transit "
             "and PKI mounts",
    "pkcs11": "the Crypto User PIN of the partition or slot (pin_env, pin_file or a secret reference); never "
              "the Crypto Officer or SO PIN",
    "aws-kms": "credentials for a role with keycensus-scanner-policy.json (kms:ListKeys, kms:ListAliases, "
               "kms:DescribeKey and the optional reads)",
    "azure-keyvault": "an identity with the keycensus inventory reader role on the subscription or management "
                      "group, plus keys and certificates get/list on vaults that use access policies",
    "gcp-kms": "a service account bound to the keycensusKmsViewer role at the organization, folder or project",
    "kubernetes": "a service account bound to the keycensus-reader ClusterRole, or a RoleBinding per namespace",
    "ciphertrust": "a read-only CipherTrust API user (username and password, or a prebuilt JWT)",
    "keysafe5": "a bearer token or client certificate with read access to keys",
    "adcs": "a Domain Users account that can bind over LDAPS (or auth: kerberos with a keytab)",
    "ct": "a valid Cert Spotter API key, or no key at all (the free tier is rate limited)",
    "atalla": "network reach to the host port, a security policy that allows 9A and 7E, and the TLS client "
              "certificate if the host port asks for one",
    "f5-bigip": "a BIG-IP user with the Auditor role on all partitions (login_provider: for a remote user)",
    "netscaler": "a NetScaler system user bound to the read-only command policy",
    "github": "a token that can list the organization's members (read:org) and read repository settings "
              "(Administration: read) for deploy keys",
    "gitlab": "a read_api token; an administrator's token for every user, deploy key and the SSH key rules",
    "dtls": "UDP reachability to each endpoint (no credentials)",
    "capture": "read access to the capture files and Zeek logs (no network, no packet capture rights)",
    "dependencies": "read access to the repositories' lockfiles and the SBOM files (no network)",
    "cbom": "read access to the CBOM files (no network, no credentials)",
    "terraform": "read access to the plan and state files (no network, no credentials, terraform not needed)",
    "git": "git on the PATH and read access to the repositories (no network, no credentials)",
}  # fmt: skip

CARRIED = ("Assets in this part were not inventoried; ones seen before are carried forward as not observed "
           "and their findings stay open.")  # fmt: skip
NOTHING = ("The source produced nothing; its assets from earlier scans are carried forward as not observed "
           "and their findings stay open.")  # fmt: skip


@dataclass
class Fix:
    action: str
    file: str | None = None


@dataclass
class Problem:
    level: str  # failed | gap | optional
    kind: str  # denied | unavailable | error | auth | network | tls | config | dependency
    scope: str  # "source", a scope name such as "mounts", or an optional permission
    detail: str  # the reason the collector recorded
    effect: str
    items: list[str] = field(default_factory=list)  # gap ids, or how many times an optional read was denied
    fix: Fix | None = None


@dataclass
class Diagnosis:
    name: str
    type: str
    status: str
    assets: int
    duration_seconds: float
    reached: list[str]
    problems: list[Problem]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------------------------- failures
_DEPENDENCY = re.compile(r"missing dependency.*?\(pip install '([^']+)'\)", re.S)
_PATTERNS = [
    ("dependency", r"missing dependency|No module named"),
    ("config", r"unknown source type|is required|needs '|needs a|must be|not set|no such option|ConfigError|"
               r"does not exist|no token present|NoSuchToken|No token matching|slot \S+ not found|"
               r"cannot open shared object file|OS exception while loading|image not found"),
    ("tls", r"CERTIFICATE_VERIFY_FAILED|certificate verify failed|SSLError|self.signed certificate|"
            r"unable to get local issuer"),
    ("auth", r"\b401\b|unauthori[sz]ed|login failed|bind failed|invalidCredentials|invalid credentials|"
             r"ExpiredToken|InvalidClientTokenId|UnrecognizedClient|AADSTS\d+|CKR_PIN_INCORRECT|PIN_INCORRECT|"
             r"invalid_grant|token.*expired"),
    ("denied", r"\b403\b|forbidden|AccessDenied|access denied|permission denied|AuthorizationFailed|"
               r"not authorized|PERMISSION_DENIED"),
    ("network", r"Connection refused|ConnectionError|Max retries|NewConnectionError|Name or service not known|"
                r"nodename nor servname|Temporary failure in name resolution|timed out|Timeout|could not connect|"
                r"No route to host|Network is unreachable|EndpointConnectionError|getaddrinfo"),
]  # fmt: skip


def classify_error(text: str) -> str:
    for kind, pattern in _PATTERNS:
        if re.search(pattern, text, re.I):
            return kind
    return GAP_ERROR


_SECRETS_POLICY = "deploy/vault/keycensus-secrets.hcl"
_SECRETS_APPROLE = "deploy/vault/keycensus-approle.sh"


def secret_store_fix(text: str) -> Fix | None:
    """The source failed before it started: keycensus could not fetch its credential from Vault."""
    if "do not allow read on this path" in text:
        return Fix("give keycensus's Vault role read on that KV path (for KV v2, the secret/data/... path)",
                   _SECRETS_POLICY)  # fmt: skip
    if "unwrap of the approle secret_id" in text:
        return Fix("deliver a fresh response-wrapped secret ID: vault write -wrap-ttl=10m -f "
                   "auth/approle/role/keycensus/secret-id", _SECRETS_APPROLE)  # fmt: skip
    if "approle login" in text:
        return Fix("check role_id and secret_id; a secret ID stops working when its secret_id_ttl passes or its "
                   "secret_id_num_uses run out, or from an address outside secret_id_bound_cidrs. Issue a new one: "
                   "vault write -f auth/approle/role/keycensus/secret-id", _SECRETS_APPROLE)  # fmt: skip
    if "kubernetes login" in text:
        return Fix("check the Vault kubernetes auth role (bound service account and namespace) and the mount path")
    return None


def failure_fix(stype: str, kind: str, text: str) -> Fix | None:
    store = secret_store_fix(text)
    if store is not None:
        return store
    if stype == "ct" and "HTTP 429" in text and "no API key" in text:
        return Fix("set api_key_env (or api_key_file, api_key_vault) in the ct source to a Cert Spotter API key; "
                   "without one the free tier stops after a few requests an hour")  # fmt: skip
    if kind == "dependency":
        m = _DEPENDENCY.search(text)
        return Fix(f"pip install '{m.group(1)}'" if m else "install the Python package the error names")
    if kind == "config":
        if "unknown source type" in text:
            return Fix("fix the source's type; `keycensus collectors` lists the known ones")
        if stype == "pkcs11" and re.search(r"shared object|OS exception while loading|image not found", text):
            return Fix("the PKCS#11 library in module: is not on this host; install the vendor client (Luna, "
                       "nShield, CloudHSM) or fix the path")  # fmt: skip
        if stype == "pkcs11" and ("token" in text or "slot" in text):
            return Fix("check token_label or slot against `pkcs11-tool --list-slots` for the same module")
        return Fix("set the option the error names in the source's config block, or the environment variable "
                   "or secret reference it points to; `keycensus validate` checks the file")  # fmt: skip
    if kind == "tls":
        return Fix("set verify_tls to the path of the CA bundle that issued the server's certificate")
    if kind == "network":
        return Fix("keycensus could not reach the service: check the URL, port, DNS, firewall and proxy from the "
                   "host that runs keycensus")  # fmt: skip
    if kind in ("auth", "denied"):
        if stype == "vault" and "sys/mounts" in text:
            return Fix("grant read on sys/mounts, or list the mounts in transit_mounts and pki_mounts",
                       FILES["vault"])  # fmt: skip
        if stype == "aws-kms" and ("organizations" in text.lower() or "ListAccounts" in text):
            return Fix("run from the management account or a delegated administrator, with "
                       "organizations:ListAccounts", FILES["aws-kms"])  # fmt: skip
        need = CREDENTIALS.get(stype)
        if need:
            prefix = "the credentials were refused; use " if kind == "auth" else "the identity lacks access; give it "
            return Fix(prefix + need, FILES.get(stype))
        return Fix("check the credentials and the account's read access in the source system")
    return Fix("run `keycensus scan -v` for the full error, and open an issue if it is a keycensus bug")


# ---------------------------------------------------------------------------------------------- gaps
def gap_fix(stype: str, scope: str, kind: str) -> Fix | None:  # noqa: C901, PLR0911, PLR0912 - one table
    denied, unavailable = kind == GAP_DENIED, kind == GAP_UNAVAILABLE
    if stype == "aws-kms":
        if scope == "accounts":
            if denied:
                return Fix("deploy the KeycensusReadOnly role in these accounts (CloudFormation StackSet) and let "
                           "the scanner assume it (sts:AssumeRole)", AWS_MEMBER_ROLE)  # fmt: skip
            return Fix("check that the accounts are ACTIVE and the role name matches member_role")
        if scope == "regions":
            if denied:
                return Fix("kms:ListKeys was denied in these regions; look for a service control policy or "
                           "permission boundary that blocks them, or drop them from regions:",
                           FILES["aws-kms"])  # fmt: skip
            return Fix("the regions are not enabled for the account (opt-in regions) or KMS was unreachable; "
                       "enable them or leave them out of regions:")  # fmt: skip
        if scope == "keys":
            return Fix("kms:DescribeKey was refused for these keys; a key policy can deny even when IAM allows, "
                       "so add the scanner role to the key policies", FILES["aws-kms"])  # fmt: skip
    if stype == "azure-keyvault":
        if scope == "subscriptions":
            return Fix("assign the keycensus inventory reader role at the management group that holds these "
                       "subscriptions", FILES["azure-keyvault"])  # fmt: skip
        if scope == "vaults":
            if denied:
                return Fix("give the identity keys and certificates get/list on these vaults: the reader role's "
                           "DataActions for RBAC vaults, an access policy for the others, Managed HSM Crypto "
                           "Auditor for Managed HSMs", AZURE_README)  # fmt: skip
            return Fix("the vault did not answer; check its network rules (firewall, private endpoint) allow the "
                       "host that runs keycensus")  # fmt: skip
    if stype == "gcp-kms":
        if scope == "projects":
            return Fix("bind the keycensusKmsViewer role at the organization or folder above these projects",
                       FILES["gcp-kms"])  # fmt: skip
        if scope == "locations":
            return Fix("cloudkms.keyRings.list was refused in these locations; check organization policies "
                       "that restrict resource locations", FILES["gcp-kms"])  # fmt: skip
    if stype == "kubernetes":
        if scope == "cert-manager" and unavailable:
            return Fix("cert-manager's CRDs are not installed in this cluster; set cert_manager: false to stop "
                       "looking")  # fmt: skip
        if scope == "cert-manager":
            return Fix("grant get/list on certificates, issuers and clusterissuers in cert-manager.io",
                       FILES["kubernetes"])  # fmt: skip
        if denied:
            return Fix("bind the keycensus-reader role in these namespaces (get/list on secrets)",
                       FILES["kubernetes"])  # fmt: skip
        return Fix("the namespaces were listed but could not be read; check that they still exist")
    if stype == "vault":
        if scope == "mounts":
            if denied:
                return Fix("add list on <mount>/keys (Transit) or <mount>/certs (PKI), and read below it, for each "
                           "mount listed", FILES["vault"])  # fmt: skip
            return Fix("the mounts did not answer; check they still exist, or remove them from transit_mounts and "
                       "pki_mounts")  # fmt: skip
        if scope == "items":
            if denied:
                return Fix("add read on <mount>/keys/* or <mount>/cert/* for these paths", FILES["vault"])
            return Fix("Vault returned an error for these keys or certificates; check the server log")
    if stype == "adcs":
        if scope == "directory":
            return Fix("the domain controller could not be read; check ldap_url, the account and LDAPS "
                       "trust, then rerun", FILES["adcs"])  # fmt: skip
        if scope == "exports":
            if unavailable:
                return Fix("the export file is missing; check the scheduled certutil -view task on that CA and "
                           "where it writes", FILES["adcs"])  # fmt: skip
            return Fix("rows without a readable certificate usually mean a localised certutil header; map the "
                       "column with field_map: {certificate: <your header>}")  # fmt: skip
    if stype in ("files", "pem", "keyfiles"):
        if unavailable:
            return Fix("the path does not exist on this host; fix it in paths:, or mount it into the container")
        return Fix("grant the account that runs keycensus read access to these paths (and execute on their "
                   "directories)")  # fmt: skip
    if stype == "keychain":
        if unavailable:
            return Fix("run this source on the Mac itself (the security command is macOS only), as the user whose "
                       "login keychain you want, or fix the path in keychains:")  # fmt: skip
        return Fix("security could not read the keychain; for another user's login keychain run as that user, "
                   "and give the terminal or agent Full Disk Access if macOS privacy settings block it")  # fmt: skip
    if stype == "windows-certstore":
        if scope == "keys":
            return Fix("key details of LocalMachine certificates need an administrator; run keycensus elevated or "
                       "as SYSTEM, or accept that exportable and hardware_backed stay unknown")  # fmt: skip
        if unavailable:
            return Fix("run this source on Windows, or run deploy/windows/certstore.ps1 on the host and point "
                       "from_file: at its JSON output; a store name that does not exist also shows here")  # fmt: skip
        return Fix("PowerShell failed; run deploy/windows/certstore.ps1 by hand to see the error (execution "
                   "policy, constrained language mode)")  # fmt: skip
    if stype == "crypto-libs":
        if scope == "images":
            if unavailable:
                return Fix("docker is not installed on this host; save the image elsewhere with `docker image save "
                           "-o api.tar <image>` and list the file under image_archives:")  # fmt: skip
            return Fix("the image could not be saved or read; check `docker pull` works for it, or give a "
                       "`docker image save` tar or an OCI layout tar under image_archives:")  # fmt: skip
        if unavailable:
            return Fix("the path does not exist on this host; fix it in paths:, or mount it into the container")
        return Fix("grant the account that runs keycensus read access to these files (system libraries are "
                   "world-readable; application folders may not be)")  # fmt: skip
    if stype == "github":
        if scope == "repositories":
            return Fix("the token cannot read these repositories' deploy keys; give it Administration: read "
                       "(fine-grained) or repo (classic) on them, or list the ones you want under "
                       "repositories:")  # fmt: skip
        if scope == "organizations":
            return Fix("the token cannot list the organization's members or repositories; give it read:org, and "
                       "approve it for the organization if it uses SAML single sign-on")  # fmt: skip
        return Fix("these users' keys could not be read; check the login names, or retry if GitHub rate limited "
                   "the scan (a token raises the limit)")  # fmt: skip
    if stype == "capture":
        if unavailable:
            return Fix("the path does not exist; fix paths: in the source")
        return Fix("a capture or Zeek log could not be read; check it is a pcap or pcapng file (gzip is fine) or a "
                   "Zeek ssl, ssh, x509 or quic log in TSV or JSON, and not truncated")  # fmt: skip
    if stype == "dependencies":
        if unavailable:
            return Fix("the path does not exist; fix paths: or sboms: in the source")
        return Fix("a lockfile or SBOM could not be parsed; check it is the file its name says (a CycloneDX JSON "
                   "SBOM for sboms:) and not truncated")  # fmt: skip
    if stype == "cbom":
        if unavailable:
            return Fix("the path does not exist; fix paths: in the source")
        return Fix("a CBOM could not be read; check it is CycloneDX 1.6 or 1.7 JSON (gzip is fine) and not "
                   "truncated. Older CycloneDX versions have no cryptographic assets")  # fmt: skip
    if stype == "terraform":
        if unavailable:
            return Fix("the path does not exist; fix paths: in the source")
        return Fix("a file could not be read as a plan or state; write it with `terraform show -json plan.bin` (or "
                   "`tofu show -json`), not the binary plan itself, and check it is not truncated")  # fmt: skip
    if stype == "git":
        if unavailable:
            return Fix("git is not installed here, or the path holds no repository; install git, fix paths:, or "
                       "raise depth: if the repositories sit deeper in the folder")  # fmt: skip
        return Fix("git could not read this repository; check the account that runs keycensus can read it, and "
                   "that it is not a shallow or partial clone missing the commits in the window")  # fmt: skip
    if stype == "gitlab":
        if scope == "settings":
            return Fix("the SSH key restrictions need an administrator's token; use one, or set settings: false")
        if scope == "projects":
            return Fix("the token cannot read these projects' deploy keys; it needs the Maintainer role on them")
        return Fix("these users' keys could not be read; an administrator's read_api token reads every user")
    if stype == "ct":
        return Fix("the CT service did not answer for these domains; rerun later, or switch provider (Cert "
                   "Spotter is more reliable than crt.sh) and add an API key for higher limits")  # fmt: skip
    if stype == "pkcs11":
        return Fix("some objects refused attribute reads; vendor HSMs often hide attributes from a Crypto User. "
                   "Run with -v to see which, and report the vendor and model in an issue")  # fmt: skip
    if stype in ("ciphertrust", "keysafe5"):
        return Fix("the key listing stopped part way; raise timeout or lower page_size and rerun")
    if stype == "atalla" and scope == "hsms":
        return Fix("the unit did not answer on its host port: check the address, the port, the TLS settings and that "
                   "the security policy allows 9A", FILES[stype])  # fmt: skip
    if stype == "atalla":
        return Fix("the key inventory file could not be read in full; check the path and its YAML", FILES[stype])
    if stype in ("f5-bigip", "netscaler"):
        if denied:
            return Fix("the user cannot read this listing; give it the read-only role the deploy note names",
                       FILES[stype])  # fmt: skip
        return Fix("the listing stopped part way; raise timeout and rerun, and check the management plane's load")
    return None


# ---------------------------------------------------------------------------------------------- optional
_OPTIONAL = {
    "aws-kms": {
        "kms:ListGrants": "grants are missing from used_by",
        "kms:GetKeyPolicy": "key-policy principals are missing from used_by",
        "kms:GetKeyRotationStatus": "rotation status is unknown",
        "kms:ListResourceTags": "tags are missing",
        "ec2:DescribeRegions": "regions: all fell back to the session's region list",
    },
    "azure-keyvault": {
        "Microsoft.KeyVault/vaults/read": (
            "vault properties (soft delete, purge protection) are missing",
            "Microsoft.KeyVault/vaults/read",
        ),
        "Microsoft.Authorization/roleAssignments/read": (
            "RBAC consumers are missing from used_by",
            "Microsoft.Authorization/roleAssignments/read",
        ),
        "keys/rotationpolicy/read": (
            "rotation policies are unknown",
            "Microsoft.KeyVault/vaults/keyrotationpolicies/read",
        ),
    },
    "gcp-kms": {"cloudkms.cryptoKeys.getIamPolicy": "IAM consumers are missing from used_by"},
    "f5-bigip": {
        "ltm/profile/client-ssl": "virtual servers are missing from used_by",
        "ltm/profile/server-ssl": "back-end client certificates are not linked to virtual servers",
        "ltm/virtual": "used_by is empty: no virtual server could be read",
        "sys/version": "the TMOS version, and so the CPE name, is missing",
    },
    "netscaler": {
        "sslcertkey_sslvserver_binding": "virtual servers are missing from used_by",
        "systemfile": ("certificates have no fingerprint, SANs or key identifiers", "show system file"),
        "nsversion": "the firmware version, and so the CPE name, is missing",
    },
    "kubernetes": {
        "pods/list": ("workloads that mount each secret are missing from used_by", 'resources: ["pods"]'),
        "ingresses/list": ("ingresses that terminate TLS with each secret are missing", 'resources: ["ingresses"]'),
        "clusterissuers/list": (
            "the issuer type of certificates issued by a ClusterIssuer is unknown",
            '"clusterissuers"',
        ),
    },
    "vault": {
        "list sys/policies/acl": ("policy consumers are missing from used_by", 'path "sys/policies/acl"'),
        "read sys/policies/acl/*": ("some policies could not be read for consumers", 'path "sys/policies/acl/*"'),
    },
}


def optional_fix(stype: str, permission: str) -> tuple[str, Fix]:
    entry = _OPTIONAL.get(stype, {}).get(permission)
    if isinstance(entry, tuple):
        effect, grant = entry
    else:
        effect, grant = entry or "some fields are missing", permission
    file = FILES.get(stype)
    if stype == "aws-kms":
        action = f"grant {grant} to the scanner role (and in the member role for organization: true)"
    elif stype == "vault":
        action = f'add {grant} {{ capabilities = ["{permission.split()[0]}"] }} to the keycensus policy'
    elif stype == "kubernetes" and permission == "clusterissuers/list":
        action = (
            "bind the keycensus-reader ClusterRole with a ClusterRoleBinding, or a small ClusterRole with "
            "list on clusterissuers: they are cluster-scoped, so a RoleBinding cannot grant them"
        )
    elif stype == "kubernetes":
        action = f"grant list on {permission.split('/')[0]} to the keycensus-reader role"
    elif stype == "f5-bigip":
        action = f"give the keycensus user read access to {grant}: the Auditor role on all partitions has it"
    elif stype == "netscaler" and permission == "systemfile":
        action = "bind a command policy that allows show system file (only for read_certificates: true)"
    elif stype == "netscaler":
        action = f"bind the read-only command policy to the keycensus user; it allows show for {grant}"
    else:
        action = f"grant {grant}"
    return effect, Fix(action, file)


def optional_grant(stype: str, permission: str) -> str:
    """The exact text the deploy file must contain for this optional permission (used by the tests)."""
    entry = _OPTIONAL.get(stype, {}).get(permission)
    return entry[1] if isinstance(entry, tuple) else permission


# ---------------------------------------------------------------------------------------------- diagnose
def _clean(text: str) -> str:
    """One line: drops the escaped newlines and tabs that JSON error bodies carry."""
    return re.sub(r"\s+", " ", re.sub(r"(\\[nt])+", " ", str(text))).strip()


def diagnose(record: dict[str, Any]) -> Diagnosis:
    """One source, from a SourceResult or an inventory.json `sources` entry."""
    stype = str(record.get("type") or "")
    cov = record.get("coverage")
    cov = cov if isinstance(cov, Coverage) else Coverage.from_dict(cov)
    error = record.get("error")
    status = record.get("status") or (SCAN_FAILED if error else SCAN_PARTIAL if cov.gap_ids else SCAN_COMPLETE)
    problems: list[Problem] = []
    if error:
        kind = classify_error(error)
        problems.append(Problem(FAILED, kind, "source", _clean(error), NOTHING,
                                fix=failure_fix(stype, kind, str(error))))  # fmt: skip
    for scope_name, scope in cov.scopes.items():
        by_kind: dict[str, list[dict]] = {}
        for g in scope.gaps:
            by_kind.setdefault(g["kind"], []).append(g)
        for kind, gaps in by_kind.items():
            reasons = sorted({_clean(g["reason"]) for g in gaps})
            detail = reasons[0] + (f" (and {len(reasons) - 1} other reason(s))" if len(reasons) > 1 else "")
            problems.append(Problem(GAP, kind, scope_name, detail, CARRIED,
                                    items=[g["id"].split(":", 1)[-1] for g in gaps],
                                    fix=gap_fix(stype, scope_name, kind)))  # fmt: skip
    for perm, n in sorted(cov.optional_denied.items()):
        effect, fix = optional_fix(stype, perm)
        problems.append(Problem(OPTIONAL, GAP_DENIED, perm, f"denied {n} time(s)", effect.capitalize() + ".",
                                fix=fix))  # fmt: skip
    reached = [line for line in cov.describe().split("; ") if line]
    if cov.unresolved:
        n = len(cov.unresolved)
        reached.append(f"{n} crypto call{'s' if n != 1 else ''} whose algorithm could not be read from the code "
                       "(listed in the report)")  # fmt: skip
    assets = record.get("assets")
    return Diagnosis(
        name=str(record.get("name")),
        type=stype,
        status=status,
        assets=len(assets) if isinstance(assets, list) else int(assets or 0),
        duration_seconds=round(float(record.get("duration_seconds") or 0), 2),
        reached=reached,
        problems=problems,
    )


def run_sources(config, names: list[str] | None = None, max_workers: int = 8) -> list[dict[str, Any]]:
    """Run the configured collectors (no policy, no reports) and return their source records."""
    from .collectors import build
    from .model import SourceResult

    wanted = [s for s in config.sources if not names or s.name in names]
    missing = sorted(set(names or []) - {s.name for s in config.sources})
    if missing:
        raise ValueError(f"no source named {', '.join(missing)} in the config")
    collectors, results = [], []
    for src in wanted:
        try:
            collectors.append(build(src))
        except Exception as exc:  # noqa: BLE001 - a bad config block is itself a diagnosis
            results.append(SourceResult(name=src.name, type=src.type, error=f"{type(exc).__name__}: {exc}"))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results += list(pool.map(lambda c: c.run(), collectors))
    order = {s.name: i for i, s in enumerate(config.sources)}
    results.sort(key=lambda r: order.get(r.name, 999))
    return [{"name": r.name, "type": r.type, "assets": len(r.assets), "error": r.error, "status": r.status,
             "coverage": r.coverage, "duration_seconds": r.duration_seconds} for r in results]  # fmt: skip


def exit_code(diagnoses: list[Diagnosis]) -> int:
    """2 when a source failed, 6 when one was partial (the same codes as `scan`), else 0."""
    statuses = {d.status for d in diagnoses}
    return 2 if SCAN_FAILED in statuses else 6 if SCAN_PARTIAL in statuses else 0


# ---------------------------------------------------------------------------------------------- output
def _wrap(text: str, indent: int, width: int = 100) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width - indent:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(cur)
    return [" " * indent + line for line in lines]


def render_text(diagnoses: list[Diagnosis], max_items: int = 5) -> str:
    counts = {s: sum(1 for d in diagnoses if d.status == s) for s in (SCAN_COMPLETE, SCAN_PARTIAL, SCAN_FAILED)}
    out = [f"{len(diagnoses)} source(s): {counts[SCAN_COMPLETE]} complete, {counts[SCAN_PARTIAL]} partial, "
           f"{counts[SCAN_FAILED]} failed", ""]  # fmt: skip
    files = False
    for d in diagnoses:
        out.append(f"{d.name} ({d.type}): {d.status}, {d.assets} asset(s), {d.duration_seconds:g}s")
        if d.reached:
            out.append("  reached     " + d.reached[0])
            out += [" " * 14 + r for r in d.reached[1:]]
        elif d.status != SCAN_FAILED:
            out.append("  reached     everything it was configured to read (this source type reports no breakdown)")
        if not d.problems:
            out.append("  ok          nothing to change")
        for p in d.problems:
            label = {FAILED: "failed", GAP: p.kind, OPTIONAL: "optional"}[p.level]
            head = "source" if p.level == FAILED else p.scope
            if p.items:
                shown = ", ".join(p.items[:max_items]) + (f" and {len(p.items) - max_items} more"
                                                          if len(p.items) > max_items else "")  # fmt: skip
                head = f"{p.scope}: {shown}"
            out.append(f"  {label:<11} {head}")
            out += _wrap(p.detail, 14)
            out += _wrap(p.effect, 14)
            if p.fix:
                out += _wrap("fix: " + p.fix.action, 14)
                if p.fix.file:
                    out.append(f"              file: {p.fix.file}")
                    files = True
        out.append("")
    if files:
        out.append(f"Files named above are in the keycensus repository: {DEPLOY_URL}")
    return "\n".join(out).rstrip() + "\n"


def render_json(diagnoses: list[Diagnosis]) -> dict[str, Any]:
    return {"status": {0: SCAN_COMPLETE, 6: SCAN_PARTIAL, 2: SCAN_FAILED}[exit_code(diagnoses)],
            "sources": [d.to_dict() for d in diagnoses]}  # fmt: skip


__all__ = ["Diagnosis", "Fix", "Problem", "classify_error", "diagnose", "exit_code", "gap_fix", "optional_fix",
           "render_json", "render_text", "run_sources", "GAP_DENIED", "GAP_UNAVAILABLE"]  # fmt: skip
