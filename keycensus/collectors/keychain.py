"""macOS Keychain: the certificates in the system and login keychains, and which of them have a private key.

    - name: mac-fleet
      type: keychain
      keychains: [system, system-roots, login]   # the default; or paths to .keychain / .keychain-db files
      identities: true                          # also list certificates with a private key (the default)

It runs `security find-certificate -a -Z -p` on each keychain and `security find-identity` to see which
certificates have a private key. Reading needs no password and shows no prompt: certificates are public, and
`find-identity` reports that a key exists without reading it. Run it as each user whose login keychain should
be in the inventory, or point `keychains:` at their files.

| Name | Keychain | Fix owner |
|---|---|---|
| `system-roots` | /System/Library/Keychains/SystemRootCertificates.keychain | Apple (OS vendor) |
| `system` | /Library/Keychains/System.keychain | yours: certificates an admin or MDM added, unless a public CA's |
| `login` | ~/Library/Keychains/login.keychain-db | yours |

A certificate with a private key is reported twice: the certificate, and a key asset with the same public key
hash, so the two show up linked. The key is marked hardware-backed when it comes from a smart card or token
keychain (CryptoTokenKit); otherwise keycensus cannot tell from `security` output, and says unknown.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ..model import GAP_DENIED, GAP_ERROR, GAP_UNAVAILABLE, KIND_KEY, CryptoAsset
from .base import Collector
from .x509util import certificate_fields

log = logging.getLogger(__name__)

NAMED = {
    "system-roots": "/System/Library/Keychains/SystemRootCertificates.keychain",
    "system": "/Library/Keychains/System.keychain",
    "login": "~/Library/Keychains/login.keychain-db",
}
DEFAULT = ["system", "system-roots", "login"]
_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")
_IDENTITY = re.compile(r"^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+\"(.*)\"", re.M)


def parse_certificates(out: bytes) -> list[x509.Certificate]:
    certs = []
    for block in _PEM.findall(out):
        try:
            certs.append(x509.load_pem_x509_certificate(block))
        except ValueError:
            continue
    return certs


def parse_identities(out: str) -> dict[str, str]:
    """SHA-1 fingerprint (upper case) -> identity name, from `security find-identity` output."""
    return {m[1].upper(): m[2] for m in _IDENTITY.finditer(out)}


class KeychainCollector(Collector):
    type_name = "keychain"

    def collect(self) -> list[CryptoAsset]:
        self.security = shutil.which("security") or ""
        wanted = [str(k) for k in self.opt.get("keychains") or DEFAULT]
        self.coverage.expect("keychains", len(wanted))
        if not self.security:
            for k in wanted:
                self.coverage.gap("keychains", k, "the security command is not here: the keychain collector runs "
                                  "on macOS", GAP_UNAVAILABLE)  # fmt: skip
            return []
        out: list[CryptoAsset] = []
        for k in wanted:
            out += self._keychain(k)
        return out

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([self.security, *args], capture_output=True, timeout=float(self.opt.get("timeout", 60)))

    def _keychain(self, name: str) -> list[CryptoAsset]:
        path = os.path.expanduser(NAMED.get(name, name))
        if not Path(path).exists():
            self.coverage.gap("keychains", name, f"{path} does not exist", GAP_UNAVAILABLE)
            return []
        try:
            res = self._run("find-certificate", "-a", "-Z", "-p", path)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.coverage.gap("keychains", name, str(exc), GAP_ERROR)
            return []
        if res.returncode != 0 and not res.stdout:
            why = res.stderr.decode(errors="replace").strip()[:200]
            kind = GAP_DENIED if "denied" in why.lower() or "not permitted" in why.lower() else GAP_ERROR
            self.coverage.gap("keychains", name, why or f"security exited {res.returncode}", kind)
            return []
        identities: dict[str, str] = {}
        if self.opt.get("identities", True):
            try:
                ident = self._run("find-identity", path)
                identities = parse_identities(ident.stdout.decode(errors="replace"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                self.coverage.gap("identities", name, str(exc), GAP_ERROR)
        self.coverage.ok("keychains")
        out: list[CryptoAsset] = []
        for cert in parse_certificates(res.stdout):
            out += self._assets(cert, path, identities)
        return out

    def _assets(self, cert: x509.Certificate, path: str, identities: dict[str, str]) -> list[CryptoAsset]:
        fields = certificate_fields(cert)
        der = cert.public_bytes(Encoding.DER)
        sha1 = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
        fields["extra"]["keychain"] = path
        out = [self.asset(native_id=f"{path}#{fields['fingerprint_sha256']}", location=path, **fields)]
        if sha1 in identities:
            token = "com.apple.setoken" in path.lower() or "token" in identities[sha1].lower()
            out.append(self.asset(
                kind=KIND_KEY, name=f"{fields['name']} (private key)", native_id=f"{path}#key:{sha1}",
                algorithm=fields["algorithm"], key_size=fields["key_size"], curve=fields["curve"],
                key_type="private-key", purposes=["sign"], location=path,
                public_key_sha256=fields["public_key_sha256"], hardware_backed=True if token else None,
                extra={"keychain": path, "identity": identities[sha1], "certificate_sha1": sha1},
            ))  # fmt: skip
        return out
