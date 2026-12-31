"""Collector registry. Add a line here to plug in a new source type."""

from __future__ import annotations

from ..config import SourceConfig
from .adcs import AdcsCollector
from .atalla import AtallaCollector
from .aws_kms import AwsKmsCollector
from .azure_keyvault import AzureKeyVaultCollector
from .base import Collector, CollectorError
from .capture import CaptureCollector
from .cbom import CbomCollector
from .ciphertrust import CipherTrustCollector
from .code import CodeCollector
from .crypto_libs import CryptoLibsCollector
from .ct import CtCollector
from .dependencies import DependenciesCollector
from .dtls_endpoint import DtlsCollector
from .f5 import F5BigIpCollector
from .gcp_kms import GcpKmsCollector
from .git_history import GitCollector
from .git_hosts import GitHubCollector, GitLabCollector
from .ike_endpoint import IkeCollector
from .keychain import KeychainCollector
from .keysafe5 import KeySafe5Collector
from .kubernetes import KubernetesCollector
from .netscaler import NetScalerCollector
from .network import NetworkCollector
from .opcua_endpoint import OpcUaCollector
from .pem_files import FilesCollector, PemCollector
from .pkcs11 import Pkcs11Collector
from .ssh_endpoint import SshCollector
from .terraform import TerraformCollector
from .tls_endpoint import TlsCollector
from .vault import VaultCollector
from .voltage import VoltageCollector
from .windows_certstore import WindowsCertStoreCollector

REGISTRY: dict[str, type[Collector]] = {
    c.type_name: c
    for c in (
        Pkcs11Collector,
        VaultCollector,
        AwsKmsCollector,
        AzureKeyVaultCollector,
        GcpKmsCollector,
        CipherTrustCollector,
        KeySafe5Collector,
        VoltageCollector,
        PemCollector,
        FilesCollector,
        TlsCollector,
        AdcsCollector,
        SshCollector,
        IkeCollector,
        OpcUaCollector,
        GitCollector,
        GitHubCollector,
        GitLabCollector,
        NetworkCollector,
        CtCollector,
        KubernetesCollector,
        CodeCollector,
        F5BigIpCollector,
        AtallaCollector,
        NetScalerCollector,
        CryptoLibsCollector,
        DependenciesCollector,
        CbomCollector,
        CaptureCollector,
        DtlsCollector,
        KeychainCollector,
        WindowsCertStoreCollector,
        TerraformCollector,
    )
}

DESCRIPTIONS = {
    "crypto-libs": "Crypto libraries in programs and container images, their versions and post-quantum TLS support",
    "keychain": "macOS Keychain certificates and identities (system, system roots, login)",
    "windows-certstore": "Windows certificate stores, with each private key's provider and export policy",
    "pkcs11": "Any PKCS#11 HSM: Thales Luna, Entrust nShield, CloudHSM, Utimaco, SoftHSM",
    "vault": "HashiCorp Vault Transit keys and PKI certificates",
    "aws-kms": "AWS KMS keys (incl. CloudHSM key stores); one account or every account and region in an Organization",
    "azure-keyvault": "Azure Key Vault and Managed HSM; one vault or every vault in every subscription",
    "gcp-kms": "Google Cloud KMS keys (software, HSM, external); one project or every project you can see",
    "ciphertrust": "Thales CipherTrust Manager key vault (REST, beyond PKCS#11)",
    "keysafe5": "Entrust KeySafe 5 / nShield Security World keys (REST, beyond PKCS#11)",
    "voltage": "OpenText Voltage SecureData key inventory export (JSON/CSV, file or URL)",
    "pem": "Files on disk: PEM/DER certificates and keys, PKCS#12 and Java keystores, SSH keys, WireGuard and "
    "OpenVPN tunnels",
    "files": "Same as pem",
    "kubernetes": "Kubernetes TLS and Opaque secrets (certificates, keys, keystores) and cert-manager Certificates",
    "code": "Source code: hard-coded private keys and keystores, crypto API calls in Python, Java, Go, JS/TS, C#, C",
    "tls": "Live TLS endpoints: protocol, cipher, key exchange (classical / hybrid / ML-KEM), chain; HTTP/3",
    "ssh": "SSH servers: offered key exchange (incl. post-quantum hybrids), host key, cipher and MAC algorithms",
    "dtls": "DTLS services (TLS over UDP: VoIP, WebRTC, VPN, CoAP): version, cipher, key exchange incl. ML-KEM",
    "ike": "IPsec / IKEv2 VPN gateways: encryption, integrity, DH group and ML-KEM (RFC 9370), before any login",
    "capture": "Packet captures and Zeek logs: TLS, SSH, IKE, QUIC and VPN handshakes, and protocols with no "
    "encryption",
    "dependencies": "Lockfiles and SBOMs: the cryptography packages applications depend on, and their PQ status",
    "cbom": "CycloneDX CBOMs made by other tools: their certificates, keys, protocols and algorithms",
    "git": "Git repositories: how commits and tags are signed (OpenPGP, SSH, X.509) and with which keys",
    "github": "GitHub: members' SSH, SSH signing and GPG keys, and repositories' deploy keys",
    "gitlab": "GitLab: users' SSH and GPG keys, deploy keys, and the instance's SSH key restrictions",
    "opcua": "OPC UA servers: security policies and modes, sign-in types and server certificate, before any session",
    "network": "Discovery: scan CIDR ranges for TLS, LDAP, SSH, IKEv2 and OPC UA endpoints, then probe each one",
    "ct": "Certificate Transparency logs: every public certificate issued for your domains (Cert Spotter or crt.sh)",
    "atalla": "Utimaco Atalla payment HSMs: MFK per unit, fleet consistency, self test, and the AKB key inventory",
    "f5-bigip": "F5 BIG-IP certificates and keys (iControl REST), with the virtual servers that serve each one",
    "netscaler": "NetScaler (Citrix ADC) certificate-key pairs (NITRO), with the SSL virtual servers bound to each",
    "terraform": "Terraform and OpenTofu plans and state: keys, certificates and TLS policies before they are "
    "deployed, and private keys kept in state",
    "adcs": "Microsoft AD CS: CA certificates and templates from AD (LDAP), issued certificates from certutil",
}


def build(cfg: SourceConfig) -> Collector:
    cls = REGISTRY.get(cfg.type)
    if cls is None:
        raise CollectorError(f"[{cfg.name}] unknown source type {cfg.type!r}; known: {', '.join(sorted(REGISTRY))}")
    return cls(cfg)


__all__ = ["REGISTRY", "DESCRIPTIONS", "build", "Collector", "CollectorError"]
