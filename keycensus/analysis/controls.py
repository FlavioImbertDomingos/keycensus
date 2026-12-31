"""The compliance controls that findings map to.

Kept deliberately short and quotable. Text is paraphrased, not the standard's
wording -- always check the standard itself.
"""

from __future__ import annotations

CONTROLS: dict[str, dict[str, str]] = {
    # ---- PCI DSS v4.0.1 ------------------------------------------------
    "PCI-DSS-4.0:3.5.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "PAN is rendered unreadable using strong cryptography",
        "why": "Weak algorithms or key sizes mean stored account data is not actually protected.",
    },
    "PCI-DSS-4.0:3.6.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "Procedures protect cryptographic keys used to protect stored account data",
        "why": "Keys must be stored in an HSM / key-encrypting key structure with restricted access.",
    },
    "PCI-DSS-4.0:3.6.1.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "Documented description of the cryptographic architecture (service providers)",
        "why": "Requires an inventory of all keys, algorithms, protocols and their expiry -- exactly what a CBOM is.",
    },
    "PCI-DSS-4.0:3.6.1.2": {
        "framework": "PCI DSS v4.0.1",
        "title": "Secret and private keys are stored encrypted, in a secure cryptographic device, or as components",
        "why": "A private key file with no passphrase or key-encrypting key is stored in none of the allowed forms.",
    },
    "PCI-DSS-4.0:3.6.1.3": {
        "framework": "PCI DSS v4.0.1",
        "title": "Access to cleartext key material is restricted to the fewest custodians necessary",
        "why": "A key file every account on the host can read has no custodians at all.",
    },
    "PCI-DSS-4.0:3.6.1.4": {
        "framework": "PCI DSS v4.0.1",
        "title": "Cryptographic keys are stored in the fewest possible locations",
        "why": "Every copy of a private key is one more place it can leak from and one more to clean up.",
    },
    "PCI-DSS-4.0:3.7.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "Generation of strong cryptographic keys",
        "why": "Key sizes below the 'strong cryptography' definition fail this control.",
    },
    "PCI-DSS-4.0:3.7.3": {
        "framework": "PCI DSS v4.0.1",
        "title": "Secure storage of cryptographic keys",
        "why": "Exportable or software-only keys weaken storage protections.",
    },
    "PCI-DSS-4.0:3.7.4": {
        "framework": "PCI DSS v4.0.1",
        "title": "Key changes at the end of the defined cryptoperiod",
        "why": "Keys older than their cryptoperiod, or with rotation disabled, fail this control.",
    },
    "PCI-DSS-4.0:3.7.5": {
        "framework": "PCI DSS v4.0.1",
        "title": "Retirement or replacement of weakened or compromised keys",
        "why": "Deprecated algorithms (3DES, SHA-1, RSA-1024) must be retired.",
    },
    "PCI-DSS-4.0:2.2.7": {
        "framework": "PCI DSS v4.0.1",
        "title": "All non-console administrative access is encrypted using strong cryptography",
        "why": "Telnet, FTP or an HTTP admin page sends the administrator's login in the clear.",
    },
    "PCI-DSS-4.0:4.2.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "Strong cryptography and protocols protect PAN in transit",
        "why": "TLS < 1.2, weak cipher suites, expired or weakly-signed certificates fail this control.",
    },
    "PCI-DSS-4.0:4.2.1.1": {
        "framework": "PCI DSS v4.0.1",
        "title": "Inventory of the trusted keys and certificates that protect PAN in transit",
        "why": "Mandatory from 31 March 2025. A certificate nobody recorded is a gap in this inventory.",
    },
    "PCI-DSS-4.0:8.3.2": {
        "framework": "PCI DSS v4.0.1",
        "title": "Strong cryptography renders all authentication factors unreadable in transmission and storage",
        "why": "A password sent in the clear can be read by anyone on the path.",
    },
    "PCI-DSS-4.0:12.3.3": {
        "framework": "PCI DSS v4.0.1",
        "title": "Inventory of cryptographic cipher suites and protocols, reviewed at least annually",
        "why": "Mandatory from 31 March 2025. Must identify deprecated algorithms and include a migration plan.",
    },
    "PCI-DSS-4.0:12.3.4": {
        "framework": "PCI DSS v4.0.1",
        "title": "Hardware and software technologies in use are reviewed at least annually",
        "why": "Includes confirming they still receive security fixes from the vendor and planning for end of life.",
    },
    "PCI-DSS-4.0:6.3.3": {
        "framework": "PCI DSS v4.0.1",
        "title": "System components are protected from known vulnerabilities by installing security patches",
        "why": "Software past its end of support gets no more public security fixes.",
    },
    # ---- NIST ----------------------------------------------------------
    "NIST-SP-800-57": {
        "framework": "NIST SP 800-57 Part 1 Rev. 5",
        "title": "Recommendation for Key Management -- cryptoperiods and security strengths",
        "why": "Defines how long keys should live and how strong they must be.",
    },
    "NIST-SP-800-52": {
        "framework": "NIST SP 800-52 Rev. 2",
        "title": "Guidelines for the selection, configuration and use of TLS implementations",
        "why": "Services that carry sensitive data or credentials are expected to use TLS 1.2 or 1.3.",
    },
    "NIST-SP-800-131A": {
        "framework": "NIST SP 800-131A",
        "title": "Transitioning the use of cryptographic algorithms and key lengths",
        "why": "3DES disallowed after 2023; SHA-1 and DSA signatures disallowed; RSA and DH under 2048 bits and DH "
        "with FIPS 186-type parameters disallowed.",
    },
    "CNSA-2.0": {
        "framework": "NSA CNSA 2.0",
        "title": "National security systems use the CNSA 2.0 algorithms, by a date for each kind of system",
        "why": "ML-KEM-1024, ML-DSA-87, LMS or XMSS, AES-256 and SHA-384 or SHA-512; CNSA 1.0 (RSA 3072, P-384) "
        "only until the system's category must use CNSA 2.0 exclusively.",
    },
    "NIST-IR-8547": {
        "framework": "NIST IR 8547 and NIST transition timelines (30 December 2026)",
        "title": "Transition to Post-Quantum Cryptography Standards",
        "why": "Curves under 384 bits (P-256, Ed25519): deprecated now, disallowed after 2027. RSA, P-384 and larger, "
        "safe-prime DH: deprecated after 2028, disallowed after 2032. SHA-1 disallowed in FIPS 140 modules after 2030.",
    },
    # ---- US federal ----------------------------------------------------
    "US-EO-14412": {
        "framework": "US Executive Order 14412 (June 2026)",
        "title": "Securing the Nation Against Advanced Cryptographic Attacks",
        "why": "Federal high value assets and high-impact systems: post-quantum key establishment by "
        "31 Dec 2030, post-quantum signatures by 31 Dec 2031.",
    },
    "US-PQC-STATEMENT-2026": {
        "framework": "US joint statement on post-quantum cryptography (ODNI, ONCD, NSA, CISA, NIST; 30 December 2026)",
        "title": "Algorithms to prioritise for post-quantum migration",
        "why": "DSA, deprecated DH groups such as IKE 22, 23 and 24, and pairing-based cryptography should be "
        "mitigated immediately; P-256, Ed25519 and other small curves should move quickly.",
    },
    # ---- Industrial control systems -------------------------------------
    "IEC-62443-3-3": {
        "framework": "IEC 62443-3-3",
        "title": "System security requirements: communication integrity and confidentiality (SR 3.1, SR 4.1)",
        "why": "Control system traffic should be protected from tampering and, where it carries secrets, from "
        "being read; sign-in credentials must not cross the network in the clear.",
    },
    "NIST-SP-800-82": {
        "framework": "NIST SP 800-82 Rev. 3",
        "title": "Guide to Operational Technology (OT) Security",
        "why": "Use the security a protocol offers (OPC UA SignAndEncrypt), segment OT networks and remove "
        "insecure or legacy protocol options.",
    },
    # ---- NIST SSDF (SP 800-218), as NCCoE SP 1800-38B maps code discovery ---------
    "NIST-SP-800-218:PS.1.1": {
        "framework": "NIST SP 800-218 (SSDF) v1.1",
        "title": "PS.1.1: store all forms of code so that only authorized people and tools can change it",
        "why": "Signed commits tie each change to a key, so a change no authorized developer made can be told apart.",
    },
    "NIST-SP-800-218:PW.7.2": {
        "framework": "NIST SP 800-218 (SSDF) v1.1",
        "title": "PW.7.2: review or analyze code, and record and triage what is found",
        "why": "A weak or quantum-vulnerable call found in the code is a finding the team should triage in its "
        "own workflow, such as the merge request gate or the issue tracker.",
    },
    "NIST-SP-800-218:RV.1.2": {
        "framework": "NIST SP 800-218 (SSDF) v1.1",
        "title": "RV.1.2: review, analyze or test code to find vulnerabilities not found before",
        "why": "Each scan of the code looks again for weak and quantum-vulnerable cryptography, including in code "
        "that was already released.",
    },
    "NIST-SP-800-218:PW.4.1": {
        "framework": "NIST SP 800-218 (SSDF) v1.1",
        "title": "PW.4.1: acquire and maintain well-secured software components from third parties",
        "why": "A cryptography package that is unmaintained, or has no post-quantum algorithms, is a component "
        "to replace or plan around.",
    },
    "NIST-FIPS-140-3": {
        "framework": "FIPS 140-3",
        "title": "Security requirements for cryptographic modules",
        "why": "Keys for regulated data should be generated and stored in validated modules.",
    },
}


def describe(control_id: str) -> dict[str, str]:
    return CONTROLS.get(control_id, {"framework": "?", "title": control_id, "why": ""})
