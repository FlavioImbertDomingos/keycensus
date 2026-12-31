"""Windows certificate store: the certificates in the machine and user stores, and the private keys behind them.

    - name: win-servers
      type: windows-certstore
      stores: [LocalMachine\\My, LocalMachine\\WebHosting, LocalMachine\\Root, LocalMachine\\CA,
               LocalMachine\\AuthRoot, CurrentUser\\My]   # the default
      # from_file: certstore.json                    # read an export made on another host (below)

On Windows it runs PowerShell over the `Cert:` drive. For each certificate with a private key it also asks
the key's provider, so the inventory says whether the key can be exported and whether it is in hardware:

| Provider | hardware_backed |
|---|---|
| Microsoft Platform Crypto Provider (TPM) | yes |
| Microsoft Smart Card Key Storage Provider, vendor smart card and HSM providers | yes |
| Microsoft Software Key Storage Provider, Microsoft Enhanced RSA and AES Cryptographic Provider | no |

Reading LocalMachine key details needs an administrator; without it the certificates are still listed and the
key details are a coverage gap. Nothing is exported: keycensus reads the export policy, not the key.

To inventory hosts where keycensus does not run, run the same script there (deploy/windows/certstore.ps1,
for example through your remote management tool) and point `from_file:` at its output, one source per host:

    powershell -NoProfile -ExecutionPolicy Bypass -File certstore.ps1 > certstore-web01.json

| Store | Fix owner |
|---|---|
| LocalMachine\\AuthRoot | Microsoft (OS vendor), updated by Windows Update |
| LocalMachine\\Root, LocalMachine\\CA | the OS vendor's for public CA and Microsoft roots; yours for the rest |
| My, WebHosting and the others | yours |
"""

from __future__ import annotations

import base64
import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any

from cryptography import x509

from ..model import GAP_DENIED, GAP_ERROR, GAP_UNAVAILABLE, KIND_KEY, CryptoAsset
from .base import Collector
from .x509util import certificate_fields

log = logging.getLogger(__name__)

DEFAULT_STORES = ["LocalMachine\\My", "LocalMachine\\WebHosting", "LocalMachine\\Root", "LocalMachine\\CA",
                  "LocalMachine\\AuthRoot", "CurrentUser\\My"]  # fmt: skip
HARDWARE = ("platform crypto provider", "smart card", "smartcard", "hsm", "luna", "nfast", "ncipher",
            "safenet", "utimaco", "yubikey", "pkcs11", "cloud hsm")  # fmt: skip
SOFTWARE = ("software key storage provider", "enhanced rsa and aes", "strong cryptographic provider",
            "enhanced cryptographic provider", "base cryptographic provider", "dss and diffie-hellman")  # fmt: skip

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$stores = @(__STORES__)
$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]
$ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]
$out = foreach ($s in $stores) {
  try { $items = @(Get-ChildItem -Path ('Cert:\' + $s)) }
  catch { [pscustomobject]@{ store = $s; error = $_.Exception.Message }; continue }
  foreach ($c in $items) {
    $prov = $null; $export = $null; $kerr = $null
    if ($c.HasPrivateKey) {
      try {
        $k = $rsa::GetRSAPrivateKey($c)
        if (-not $k) { $k = $ecdsa::GetECDsaPrivateKey($c) }
        if ($k -and $k.PSObject.Properties['Key']) {
          $prov = $k.Key.Provider.Provider; $export = [string]$k.Key.ExportPolicy }
        elseif ($k -and $k.PSObject.Properties['CspKeyContainerInfo']) {
          $prov = $k.CspKeyContainerInfo.ProviderName; $export = [string]$k.CspKeyContainerInfo.Exportable }
      } catch { $kerr = $_.Exception.Message }
    }
    [pscustomobject]@{ store = $s; der = [Convert]::ToBase64String($c.RawData); has_key = [bool]$c.HasPrivateKey;
      provider = $prov; export = $export; key_error = $kerr; friendly = $c.FriendlyName }
  }
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 3
"""


def script(stores: list[str]) -> str:
    quoted = ", ".join("'" + s.replace("'", "''") + "'" for s in stores)
    return SCRIPT.replace("__STORES__", quoted).strip() + "\n"


def _decode(raw: bytes) -> str:
    """Windows PowerShell 5.1 writes `>` redirections as UTF-16 with a BOM; PowerShell 7 as UTF-8."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def exportable(policy: str | None) -> bool | None:
    """CNG ExportPolicy ('AllowExport, AllowPlaintextExport', 'None') or CSP Exportable ('True'/'False')."""
    if policy is None or policy == "":
        return None
    p = policy.lower()
    if p in ("true", "false"):
        return p == "true"
    return "allowexport" in p or "allowplaintextexport" in p


def hardware(provider: str | None) -> bool | None:
    if not provider:
        return None
    p = provider.lower()
    if any(h in p for h in HARDWARE):
        return True
    if any(s in p for s in SOFTWARE):
        return False
    return None


class WindowsCertStoreCollector(Collector):
    type_name = "windows-certstore"

    def collect(self) -> list[CryptoAsset]:
        stores = [str(s) for s in self.opt.get("stores") or DEFAULT_STORES]
        self.coverage.expect("stores", len(stores))
        rows = self._rows(stores)
        if rows is None:
            return []
        out: list[CryptoAsset] = []
        failed = set()
        for row in rows:
            store = str(row.get("store") or "")
            if row.get("error"):
                why = str(row["error"])[:200]
                kind = GAP_DENIED if "denied" in why.lower() else GAP_UNAVAILABLE
                self.coverage.gap("stores", store, why, kind)
                failed.add(store)
                continue
            out += self._assets(row, store)
        for _ in set(stores) - failed:
            self.coverage.ok("stores")
        return out

    def _rows(self, stores: list[str]) -> list[dict[str, Any]] | None:
        src = self.opt.get("from_file")
        if src:
            try:
                text = _decode(Path(str(src)).read_bytes())
            except OSError as exc:
                for s in stores:
                    self.coverage.gap("stores", s, f"cannot read {src}: {exc}", GAP_UNAVAILABLE)
                return None
        else:
            shell = shutil.which("powershell") or shutil.which("pwsh")
            if not shell:
                for s in stores:
                    self.coverage.gap("stores", s, "PowerShell is not here: run on Windows, or use from_file",
                                      GAP_UNAVAILABLE)  # fmt: skip
                return None
            try:
                res = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script(stores)],
                                     capture_output=True, timeout=float(self.opt.get("timeout", 120)))  # fmt: skip
            except (OSError, subprocess.TimeoutExpired) as exc:
                for s in stores:
                    self.coverage.gap("stores", s, str(exc), GAP_ERROR)
                return None
            text = res.stdout.decode("utf-8", errors="replace")
            if res.returncode != 0 and not text.strip():
                why = res.stderr.decode(errors="replace").strip()[:200] or f"PowerShell exited {res.returncode}"
                for s in stores:
                    self.coverage.gap("stores", s, why, GAP_ERROR)
                return None
        try:
            data = json.loads(text or "[]")
        except ValueError as exc:
            for s in stores:
                self.coverage.gap("stores", s, f"not the script's JSON output: {exc}", GAP_ERROR)
            return None
        rows = data if isinstance(data, list) else [data]
        if src:  # keep only the stores asked for
            wanted = {s.lower() for s in stores}
            rows = [r for r in rows if str(r.get("store") or "").lower() in wanted]
        return rows

    def _assets(self, row: dict[str, Any], store: str) -> list[CryptoAsset]:
        try:
            cert = x509.load_der_x509_certificate(base64.b64decode(row.get("der") or ""))
            fields = certificate_fields(cert)
        except ValueError:
            self.coverage.gap("certificates", store, "a certificate could not be parsed", GAP_ERROR)
            return []
        location = f"Cert:\\{store}"
        fields["extra"].update({"store": store, "friendly_name": row.get("friendly") or None})
        fp = fields["fingerprint_sha256"]
        out = [self.asset(native_id=f"{store}#{fp}", location=location, **fields)]
        if row.get("has_key"):
            provider = row.get("provider")
            if row.get("key_error"):
                self.coverage.gap("keys", f"{store}#{fp[:16]}", str(row["key_error"])[:200], GAP_DENIED)
            out.append(self.asset(
                kind=KIND_KEY, name=f"{fields['name']} (private key)", native_id=f"{store}#key:{fp}",
                algorithm=fields["algorithm"], key_size=fields["key_size"], curve=fields["curve"],
                key_type="private-key", purposes=["sign"], location=location,
                public_key_sha256=fields["public_key_sha256"], exportable=exportable(row.get("export")),
                hardware_backed=hardware(provider),
                extra={"store": store, "provider": provider, "export_policy": row.get("export")},
            ))  # fmt: skip
        return out
