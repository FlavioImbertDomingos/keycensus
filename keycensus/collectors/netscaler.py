"""Collector: NetScaler (Citrix ADC) certificate-key pairs and the SSL virtual servers that use them, over NITRO.

    - name: adc-dc1
      type: netscaler
      url: https://adc-dc1.example.com            # the NSIP
      username: keycensus                          # a system user bound to the built-in read-only command policy
      password_env: NETSCALER_PASSWORD
      verify_tls: /etc/ssl/certs/corp-ca.pem
      read_certificates: false                     # also download each certificate file (needs `show system file`)

Reads, all GET:

* `/nitro/v1/config/sslcertkey`: every certificate-key pair. `certkey` (the pair's name), `cert` and `key`
  (file names under /nsconfig/ssl), `subject`, `issuer`, `serial`, `signaturealg`, `publickey`,
  `publickeysize`, `clientcertnotbefore`, `clientcertnotafter`, `status`, `certificatetype` (ROOT_CERT,
  INTM_CERT, SRVR_CERT, CLNT_CERT), `password` (the key file is encrypted), `fipskey` (the key is in the
  appliance's FIPS HSM), `hsmkey` (the key is in an external HSM), `linkcertkeyname` (the issuing CA's pair).
  Each pair becomes a certificate asset, and a private key asset when it has a key.
* `/nitro/v1/config/nsversion`: the firmware release and build, kept on every asset as
  `extra.netscaler_version` and named as a CPE (`cpe:2.3:a:citrix:netscaler_application_delivery_controller:
  14.1-29.72`, the form NVD's version ranges use). Optional: without it only the version is missing.
* `/nitro/v1/config/sslcertkey_sslvserver_binding?bulkbindings=yes`: which SSL virtual servers each pair is
  bound to, for `used_by`. Refused, it is reported as an optional permission.
* With `read_certificates: true`, `/nitro/v1/config/systemfile` for each certificate file, so the certificate
  is parsed in full: SHA-256 fingerprint (the same identity as the `tls` collector's view of the virtual
  server), SANs, key identifiers, and the public key, which the pair's private key shares, so the same key
  on another appliance or in a file is found by `private-key-copied`. The read-only command policy
  excludes `show system file`, so this needs a custom policy that adds it; refused, it is an optional
  permission and the metadata above stays.

Authentication sends X-NITRO-USER and X-NITRO-PASS with each request, so no session is left behind.
Admin partitions other than the default are not read yet.

Field names are from the NITRO API reference (configuration/ssl/sslcertkey) and checked against recorded
responses, not yet against a live appliance; see QUALIFICATION.md.
"""

from __future__ import annotations

import base64
import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import requests
from cryptography import x509

from ..model import (
    ALG_DSA,
    ALG_EC,
    ALG_RSA,
    ALG_UNKNOWN,
    KIND_CERTIFICATE,
    KIND_KEY,
    STATE_ACTIVE,
    STATE_DEACTIVATED,
    STATE_PRE_ACTIVATION,
    STATE_UNKNOWN,
    CryptoAsset,
)
from .base import Collector
from .f5 import common_name
from .x509util import certificate_fields

log = logging.getLogger(__name__)

STATUS = {"valid": STATE_ACTIVE, "expired": STATE_DEACTIVATED, "not yet valid": STATE_PRE_ACTIVATION}


def public_key_algorithm(value: str | None) -> str:
    v = str(value or "").upper()
    if "RSA" in v:
        return ALG_RSA
    if "EC" in v:  # ECDSA, EC, ECC
        return ALG_EC
    if "DSA" in v:
        return ALG_DSA
    return ALG_UNKNOWN


def signature_hash(alg: str | None) -> str | None:
    m = re.search(r"(sha-?\d+|md5|md2|md4)", str(alg or ""), re.I)
    return m.group(1).upper().replace("-", "") if m else None


def nitro_time(value: str | None) -> datetime | None:
    """`Mar  1 00:00:00 2027 GMT` -> datetime (UTC)."""
    text = " ".join(str(value or "").split()).replace(" GMT", "")
    for fmt in ("%b %d %H:%M:%S %Y", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


class NetScalerCollector(Collector):
    type_name = "netscaler"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.url = str(self.opt.get("url", "")).rstrip("/")
        if not self.url:
            raise ValueError(f"[{self.name}] url is required")
        self.host = re.sub(r"^https?://", "", self.url).split("/")[0]
        self.session = requests.Session()
        verify = self.opt.get("verify_tls", True)
        self.session.verify = verify if isinstance(verify, str) else bool(verify)
        self.timeout = float(self.opt.get("timeout", 20))

    def _get(self, resource: str, params: dict | None = None, raw_query: str = "") -> dict:
        url = f"{self.url}/nitro/v1/config/{resource}{raw_query}"
        r = self.session.get(url, params=params, timeout=self.timeout)
        if r.status_code >= 400:
            raise RuntimeError(f"GET {resource} -> {r.status_code}: {r.text[:200]}")
        return r.json() or {}

    def collect(self) -> list[CryptoAsset]:
        self.session.headers["X-NITRO-USER"] = self.cfg.secret("username", required=True)
        self.session.headers["X-NITRO-PASS"] = self.cfg.secret("password", required=True)
        pairs = self._get("sslcertkey").get("sslcertkey") or []
        self.coverage.expect("certkeys", len(pairs))
        users = self._bindings()
        self.version = self._version()
        read_files = bool(self.opt.get("read_certificates", False))
        assets: list[CryptoAsset] = []
        for p in pairs:
            used_by = users.get(str(p.get("certkey")), [])
            parsed = self._certificate_file(p) if read_files and p.get("cert") else None
            spki = (parsed or {}).get("public_key_sha256")
            assets.append(self._cert(p, used_by, parsed))
            if p.get("key") or p.get("fipskey") or p.get("hsmkey"):
                assets.append(self._key(p, used_by, spki))
            self.coverage.ok("certkeys")
        return assets

    def _version(self) -> str | None:
        """'NetScaler NS14.1: Build 29.72.nc, ...' from nsversion; None if the account may not read it."""
        try:
            row = self._get("nsversion").get("nsversion") or {}
        except (RuntimeError, requests.RequestException) as exc:
            log.info("[%s] nsversion not read: %s", self.name, exc)
            self.coverage.optional("nsversion")
            return None
        if isinstance(row, list):
            row = row[0] if row else {}
        return str(row.get("version") or "") or None

    def _bindings(self) -> dict[str, list[dict[str, str]]]:
        try:
            rows = self._get("sslcertkey_sslvserver_binding", {"bulkbindings": "yes"})
        except (RuntimeError, requests.RequestException) as exc:
            log.info("[%s] bindings not read: %s", self.name, exc)
            self.coverage.optional("sslcertkey_sslvserver_binding")
            return {}
        out: dict[str, list[dict[str, str]]] = {}
        for b in rows.get("sslcertkey_sslvserver_binding") or []:
            vs = b.get("servername") or b.get("vservername")
            if not vs:
                continue
            entry = {"type": "virtual-server", "id": str(vs), "via": "ssl binding"}
            if entry not in out.setdefault(str(b.get("certkey")), []):
                out[str(b.get("certkey"))].append(entry)
        return out

    def _certificate_file(self, p: dict) -> dict[str, Any] | None:
        path = str(p["cert"])
        folder, _, name = path.rpartition("/")
        folder = folder or "/nsconfig/ssl"
        query = f"?args=filename:{quote(name, safe='')},filelocation:{quote(folder, safe='')}"
        try:
            rows = self._get("systemfile", raw_query=query).get("systemfile") or []
        except (RuntimeError, requests.RequestException) as exc:
            log.info("[%s] certificate file %s not read: %s", self.name, path, exc)
            self.coverage.optional("systemfile")
            return None
        if not rows or not rows[0].get("filecontent"):
            return None
        data = base64.b64decode(rows[0]["filecontent"])
        try:
            cert = (x509.load_pem_x509_certificate(data) if b"-----BEGIN" in data
                    else x509.load_der_x509_certificate(data))  # fmt: skip
        except ValueError:
            log.info("[%s] %s is not a certificate keycensus can parse", self.name, path)
            return None
        return certificate_fields(cert)

    def _cert(self, p: dict, used_by: list[dict[str, str]], parsed: dict[str, Any] | None) -> CryptoAsset:
        types = [str(t).upper() for t in p.get("certificatetype") or []]
        subject, issuer = p.get("subject"), p.get("issuer")
        extra = {"certkey": p.get("certkey"), "cert_file": p.get("cert"), "serial": p.get("serial"),
                 "certificate_type": types, "is_ca": any(t in ("ROOT_CERT", "INTM_CERT") for t in types),
                 "linked_ca": p.get("linkcertkeyname"), "netscaler": self.host,
                 "netscaler_version": getattr(self, "version", None),
                 "virtual_servers": sorted({u["id"] for u in used_by})}  # fmt: skip
        fields: dict[str, Any] = {
            "kind": KIND_CERTIFICATE,
            "name": common_name(subject) or str(p.get("certkey")),
            "algorithm": public_key_algorithm(p.get("publickey")),
            "key_size": int(p["publickeysize"]) if p.get("publickeysize") else None,
            "key_type": "public-key",
            "purposes": ["verify"],
            "created": nitro_time(p.get("clientcertnotbefore")),
            "expires": nitro_time(p.get("clientcertnotafter")),
            "state": STATUS.get(str(p.get("status", "")).lower(), STATE_UNKNOWN),
            "subject": subject,
            "issuer": issuer,
            "signature_algorithm": p.get("signaturealg"),
            "signature_hash": signature_hash(p.get("signaturealg")),
            "self_signed": "ROOT_CERT" in types or (bool(subject) and subject == issuer),
        }
        if parsed:  # the certificate itself: everything above, exactly, plus fingerprint, SANs and key ids
            pextra = parsed.pop("extra", {})
            fields.update({k: v for k, v in parsed.items() if k != "name"})
            extra.update(pextra)
        return self.asset(native_id=f"certkey:{p.get('certkey')}", location=f"{self.host} {p.get('cert')}",
                          used_by=used_by, extra=extra, **fields)  # fmt: skip

    def _key(self, p: dict, used_by: list[dict[str, str]], spki: str | None = None) -> CryptoAsset:
        hsm = p.get("fipskey") or p.get("hsmkey")
        encrypted = bool(p.get("password"))
        extra = {"certkey": p.get("certkey"), "key_file": p.get("key"), "fipskey": p.get("fipskey"),
                 "hsmkey": p.get("hsmkey"), "encrypted": encrypted, "netscaler": self.host,
                 "netscaler_version": getattr(self, "version", None),
                 "virtual_servers": sorted({u["id"] for u in used_by})}  # fmt: skip
        if not hsm and not encrypted:
            extra["in_clear"] = True
        return self.asset(
            kind=KIND_KEY,
            name=str(p.get("certkey")),
            native_id=f"key:{p.get('certkey')}",
            location=f"{self.host} {hsm or p.get('key')}",
            algorithm=public_key_algorithm(p.get("publickey")),
            key_size=int(p["publickeysize"]) if p.get("publickeysize") else None,
            key_type="private-key",
            purposes=["sign", "decrypt"],
            state=STATUS.get(str(p.get("status", "")).lower(), STATE_UNKNOWN),
            hardware_backed=bool(hsm),
            exportable=not hsm,
            # NetScaler refuses a pair whose key does not match the certificate, so the certificate's public
            # key is the key's: with read_certificates, the same key elsewhere is matched (private-key-copied)
            public_key_sha256=spki,
            used_by=used_by,
            extra={k: v for k, v in extra.items() if v not in (None, "")},
        )
