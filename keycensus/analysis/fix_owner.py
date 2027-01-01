"""Who can fix it: yours, a public CA's, the OS vendor's, or a product vendor's.

A scan that reads trust stores and TLS chains finds many certificates you do not control: the roots your
operating system ships, the CA bundle inside a JDK or a Python package, the intermediate a public CA signs your
certificate with. Their findings are real, but you cannot fix them, and a list where they outnumber your own
keys hides what you can act on. Each finding says whose fix it is:

- `you`: your keys, your certificates, your CAs (AD CS, Vault PKI, anything not recognised below);
- `public-ca`: a CA certificate a public certification authority runs; it replaces its own, and you replace
  your certificates when it does;
- `os-vendor`: a certificate in the operating system's trust store, or a crypto library its packages
  installed (/usr/lib, /lib64, C:\\Windows\\System32); an OS update changes it;
- `product-vendor`: a certificate or key shipped inside a product or a runtime (a JDK's cacerts, a Python
  package's CA bundle) or managed by a cloud provider (AWS-managed KMS keys); an upgrade or the provider
  changes it.

The test is deliberately narrow, so anything it does not recognise stays yours. Certificates you add to a
trust store yourself (/usr/local/share/ca-certificates, /etc/pki/ca-trust/source/anchors) stay yours, and so
do CA certificates in the system stores that also take your own additions (the macOS System keychain, the
Windows LocalMachine Root and CA stores) unless a public CA or the OS vendor runs them.
"""

from __future__ import annotations

import re
from typing import Any

from ..model import CryptoAsset

YOU, PUBLIC_CA, OS_VENDOR, PRODUCT_VENDOR = "you", "public-ca", "os-vendor", "product-vendor"
OWNERS = (YOU, PUBLIC_CA, OS_VENDOR, PRODUCT_VENDOR)
LABEL = {YOU: "yours", PUBLIC_CA: "a public CA's", OS_VENDOR: "the OS vendor's", PRODUCT_VENDOR: "a product vendor's"}

# Your own additions to a trust store come first: they are yours even under a system path.
_LOCAL_ANCHORS = re.compile(r"/usr/local/share/ca-certificates/|/etc/pki/ca-trust/source/anchors/|"
                            r"/etc/pki/trust/anchors/", re.I)  # fmt: skip
_OS_STORES = re.compile(
    r"^/etc/ssl/certs/|^/etc/ssl/cert\.pem$|^/usr/share/ca-certificates/|^/etc/pki/ca-trust/extracted/|"
    r"^/etc/pki/tls/certs/ca-bundle|^/etc/ca-certificates/|^/usr/share/pki/|^/etc/ssl/ca-bundle\.pem$|"
    r"^/System/Library/(Keychains|Security)/|^/Library/Keychains/System|"
    r"^[a-z]:\\windows\\system32\\|^cert:\\localmachine\\(root|authroot|ca)$",
    re.I)  # fmt: skip
# System stores that also hold what an administrator, MDM or Group Policy added: a CA certificate there is the OS
# vendor's only if a public CA or the OS vendor runs it.
_ADMIN_STORES = re.compile(r"^/Library/Keychains/System|^cert:\\localmachine\\(root|ca)$", re.I)
# Crypto libraries the operating system's packages installed (crypto-libs collector, outside a container image)
_OS_LIBS = re.compile(r"^/(usr/)?(lib|lib32|lib64|libexec|bin|sbin)/|^/System/Library/|^/usr/lib/system/|"
                      r"^[a-z]:\\windows\\(system32|syswow64)\\", re.I)  # fmt: skip
_PRODUCT_STORES = [
    (re.compile(r"/lib/security/cacerts$|/jre/lib/security/cacerts$", re.I), "the JDK vendor"),
    (re.compile(r"/certifi/cacert\.pem$", re.I), "the certifi package"),
    (re.compile(r"/botocore/cacert\.pem$", re.I), "botocore"),
    (re.compile(r"/site-packages/[^/]+/.*cacert\.pem$|/dist-packages/[^/]+/.*cacert\.pem$", re.I),
     "the Python package that bundles it"),
    (re.compile(r"/(site|dist)-packages/.+\.(pem|crt)$", re.I), "the Python package that bundles it"),
    (re.compile(r"/node_modules/.+\.(pem|crt)$", re.I), "the npm package that bundles it"),
    (re.compile(r"/Contents/Resources/.*\.(pem|crt)$", re.I), "the application that bundles it"),
]  # fmt: skip
# Public certification authorities (CCADB members and their brands). A CA certificate whose subject names one
# is theirs to replace. Matching is on the organisation or common name, case-insensitive.
PUBLIC_CA_NAMES = (
    "DigiCert", "Sectigo", "COMODO", "Let's Encrypt", "Internet Security Research Group", "ISRG", "GlobalSign",
    "Entrust", "GoDaddy", "Go Daddy", "Starfield", "Amazon", "Google Trust Services", "GTS Root", "Microsoft",
    "IdenTrust", "Buypass", "Certum", "Asseco", "SSL.com", "Actalis", "HARICA", "QuoVadis", "Thawte", "GeoTrust",
    "VeriSign", "Symantec", "Baltimore", "CyberTrust", "Telia", "SECOM", "Certigna", "Izenpe", "Network Solutions",
    "Trustwave", "SecureTrust", "SwissSign", "D-TRUST", "T-Systems", "TeleSec", "AffirmTrust", "Certainly",
    "ZeroSSL", "Apple Public", "emSign", "e-Tugra", "Hongkong Post", "TWCA", "Chunghwa", "NAVER", "Atos",
    "OISTE", "WISeKey", "Autoridad de Certificacion Firmaprofesional", "ACCV", "AC RAIZ FNMT",
    "Comodo", "UserTrust", "USERTrust", "AAA Certificate Services", "Trustico", "RapidSSL", "Cloudflare",
    "Apple Inc", "Apple Root",
)  # fmt: skip
_PUBLIC_CA = re.compile("|".join(re.escape(n) for n in PUBLIC_CA_NAMES), re.I)
# Sources that are your own PKI: a CA certificate found there is yours, whatever it is called.
YOUR_PKI_TYPES = {"adcs", "vault", "kubernetes", "ciphertrust", "keysafe5", "pkcs11", "atalla"}


def _subject_names(a: CryptoAsset) -> str:
    m = re.findall(r"(?:^|[,/])\s*(?:O|CN)=([^,/]+)", a.subject or "")
    return " ".join(m) or (a.subject or a.name or "")


def classify(a: CryptoAsset, extra_public_cas: list[str] | None = None) -> tuple[str, str]:
    """(who, why) for one asset. Everything not recognised is yours."""
    where = str(a.location or "")
    if where and _LOCAL_ANCHORS.search(where):
        return YOU, "added to the trust store locally"
    if a.kind == "certificate" and where and _ADMIN_STORES.search(where):
        if not _PUBLIC_CA.search(_subject_names(a)):
            return YOU, "added to the system store by an administrator, MDM or Group Policy"
    if a.kind == "certificate" and where and _OS_STORES.search(where):
        return OS_VENDOR, f"in the operating system's trust store ({where}); an OS update changes it"
    if a.kind == "library":
        ex = a.extra or {}
        if not ex.get("image") and _OS_LIBS.search(str(ex.get("file") or where)):
            return OS_VENDOR, ("installed by the operating system's packages; an OS update replaces it, and "
                               "distributions often backport fixes under the old version number")  # fmt: skip
        return YOU, ""
    for rx, who in _PRODUCT_STORES:
        if where and rx.search(where):
            return PRODUCT_VENDOR, f"shipped in a product's CA bundle ({where}); an upgrade of {who} changes it"
    manager = str((a.extra or {}).get("key_manager") or "").upper()
    if manager in ("AWS", "GOOGLE", "MICROSOFT"):
        return PRODUCT_VENDOR, f"a {manager.title()}-managed key; the cloud provider rotates and replaces it"
    if a.kind == "certificate" and (a.extra or {}).get("is_ca") and (a.source_type or "") not in YOUR_PKI_TYPES:
        names = _subject_names(a)
        extra = re.compile("|".join(re.escape(n) for n in extra_public_cas), re.I) if extra_public_cas else None
        if _PUBLIC_CA.search(names) or (extra and extra.search(names)):
            return (
                PUBLIC_CA,
                f"a CA certificate {names.strip()} runs; it replaces its own, you replace yours when it does",
            )
    return YOU, ""


def annotate(findings: list[Any], assets: list[CryptoAsset], extra_public_cas: list[str] | None = None) -> None:
    """Set fix_owner and fix_owner_why on each finding from its asset."""
    by_id = {a.id: a for a in assets}
    cache: dict[str, tuple[str, str]] = {}
    for f in findings:
        a = by_id.get(f.asset_id)
        if a is None:
            continue
        if a.id not in cache:
            cache[a.id] = classify(a, extra_public_cas)
        f.fix_owner, why = cache[a.id]
        f.fix_owner_why = why or None


def counts(findings: list[Any]) -> dict[str, int]:
    out = dict.fromkeys(OWNERS, 0)
    for f in findings:
        who = f.get("fix_owner") if isinstance(f, dict) else getattr(f, "fix_owner", YOU)
        out[who or YOU] = out.get(who or YOU, 0) + 1
    return out
