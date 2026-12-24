"""Collector: F5 BIG-IP certificates and keys, and the virtual servers that use them, over iControl REST.

    - name: lb-dc1
      type: f5-bigip
      url: https://bigip-dc1.example.com          # the management address
      username: keycensus                          # a user with the Auditor role (read-only, all partitions)
      password_env: F5_PASSWORD
      verify_tls: /etc/ssl/certs/corp-ca.pem
      # login_provider: tmos                       # or the name of a remote auth provider (LDAP, RADIUS, TACACS+)
      # auth: token                                # token (default) | basic
      include_bundles: false                       # CA bundles (ca-bundle.crt ...) are trust stores, not identities

Reads, all GET:

* `/mgmt/tm/sys/file/ssl-cert`: every certificate in every partition. `fingerprint` (SHA256/AB:CD...),
  `subject`, `issuer`, `expirationDate` (epoch seconds), `keyType`, `certificateKeySize`,
  `certificateKeyCurveName`, `serialNumber`, `subjectAlternativeName`, `isBundle`, `createTime`.
* `/mgmt/tm/sys/file/ssl-key`: every key: `keyType`, `keySize`, `curveName`, `securityType` (`normal` is a
  file on the appliance, `password` a passphrase-protected file, `fips` the appliance's FIPS HSM, `netHSM`
  a network HSM). Key material is never requested.
* `/mgmt/tm/sys/version`: the TMOS version and build, kept on every asset as `extra.bigip_version` and named
  as a CPE (`cpe:2.3:a:f5:big-ip_local_traffic_manager:<version>`), so the appliance's own advisories can be
  matched. Optional: an account that may not read it loses only the version.
* `/mgmt/tm/ltm/profile/client-ssl` and `server-ssl`: which certificate and key each profile uses
  (`certKeyChain`, or the older `cert` / `key`), and `/mgmt/tm/ltm/virtual?expandSubcollections=true`:
  which profiles each virtual server attaches, and its destination. Together they fill `used_by` with the
  virtual servers that serve each certificate. Either listing being refused leaves `used_by` empty and is
  reported as an optional permission, not a failure.

The certificate fingerprint is the SHA-256 of the certificate, so a certificate on the BIG-IP and the same
certificate seen by the `tls` collector on the virtual server's address, or in a file, are one identity
(see IDENTITY.md). For the TLS versions and ciphers a virtual server accepts, point the `tls` collector at
its address: that measures what clients get, which the profile's cipher string only implies.

Field names are from F5's iControl REST reference (APIRef tm sys file ssl-cert, ssl-key) and checked
against recorded responses, not yet against a live appliance; see QUALIFICATION.md.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

import requests

from ..model import (
    ALG_DSA,
    ALG_EC,
    ALG_RSA,
    ALG_UNKNOWN,
    KIND_CERTIFICATE,
    KIND_KEY,
    STATE_ACTIVE,
    STATE_DEACTIVATED,
    STATE_UNKNOWN,
    CryptoAsset,
)
from .base import Collector, gap_kind

log = logging.getLogger(__name__)

CURVES = {
    "prime256v1": ("P-256", 256), "secp256r1": ("P-256", 256), "secp384r1": ("P-384", 384),
    "secp521r1": ("P-521", 521), "prime384v1": ("P-384", 384), "prime521v1": ("P-521", 521),
}  # fmt: skip
HARDWARE_SECURITY = {"fips", "nethsm"}
PAGE = 500


def key_algorithm(key_type: str | None) -> str:
    """`rsa-private`, `rsa-public`, `ec-private`, `ec-public`, `dsa-private` -> canonical algorithm."""
    t = str(key_type or "").lower()
    if t.startswith("rsa"):
        return ALG_RSA
    if t.startswith(("ec", "ecdsa")):
        return ALG_EC
    if t.startswith("dsa"):
        return ALG_DSA
    return ALG_UNKNOWN


def curve(name: str | None, size: int | None) -> tuple[str | None, int | None]:
    n = str(name or "").lower()
    if not n or n == "none":
        return None, size
    return CURVES.get(n, (name, size))


def fingerprint_sha256(value: str | None) -> str | None:
    """`SHA256/AB:CD:...` -> `abcd...` (64 hex), the form identity matching uses. Anything else -> None."""
    v = str(value or "")
    algo, _, hexpart = v.partition("/")
    digest = re.sub(r"[^0-9a-fA-F]", "", hexpart if hexpart else algo)
    if (not hexpart or algo.upper().replace("-", "") == "SHA256") and len(digest) == 64:
        return digest.lower()
    return None


def common_name(dn: str | None) -> str | None:
    m = re.search(r"(?:^|[,/]\s*)CN=([^,/]+)", str(dn or ""))
    return m.group(1).strip() if m else None


def _time(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, int | float) or str(value).isdigit():
        return datetime.fromtimestamp(int(value), UTC)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _sans(value: str | None) -> list[str]:
    return [s.split(":", 1)[-1].strip() for s in str(value or "").split(",") if s.strip()]


class F5BigIpCollector(Collector):
    type_name = "f5-bigip"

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

    # ------------------------------------------------------------ http
    def _login(self) -> None:
        user = self.cfg.secret("username", required=True)
        password = self.cfg.secret("password", required=True)
        if str(self.opt.get("auth", "token")) == "basic":
            self.session.auth = (user, password)
            return
        body = {"username": user, "password": password, "loginProviderName": str(self.opt.get("login_provider",
                                                                                             "tmos"))}  # fmt: skip
        r = self.session.post(f"{self.url}/mgmt/shared/authn/login", json=body, timeout=self.timeout)
        if r.status_code >= 400:
            raise RuntimeError(f"login failed: {r.status_code} {r.text[:200]}")
        token = ((r.json() or {}).get("token") or {}).get("token")
        if not token:
            raise RuntimeError("login response carried no token")
        self.session.headers["X-F5-Auth-Token"] = token

    def _get(self, path: str, params: dict | None = None) -> dict:
        r = self.session.get(f"{self.url}{path}", params=params, timeout=self.timeout)
        if r.status_code >= 400:
            raise RuntimeError(f"GET {path} -> {r.status_code}: {r.text[:200]}")
        return r.json() or {}

    def _items(self, path: str, scope: str, extra: dict | None = None) -> list[dict]:
        """Every item of a collection, paged with $top/$skip. A page that fails after the first is a gap."""
        out: list[dict] = []
        skip = 0
        while True:
            try:
                page = self._get(path, {**(extra or {}), "$top": PAGE, "$skip": skip})
            except (RuntimeError, requests.RequestException) as exc:
                if not skip:
                    raise
                self.coverage.gap(scope, "listing", f"stopped at $skip={skip}: {exc}", gap_kind(exc))
                return out
            items = page.get("items") or []
            out += items
            self.coverage.ok(scope, len(items))
            if len(items) < PAGE:
                return out
            skip += len(items)

    # ------------------------------------------------------------ collect
    def collect(self) -> list[CryptoAsset]:
        self._login()
        certs = self._items("/mgmt/tm/sys/file/ssl-cert", "certificates")
        keys = self._items("/mgmt/tm/sys/file/ssl-key", "keys")
        users = self._usage()
        self.version = self._version()
        include_bundles = bool(self.opt.get("include_bundles", False))
        assets: list[CryptoAsset] = []
        for c in certs:
            if str(c.get("isBundle", "false")).lower() == "true" and not include_bundles:
                continue
            assets.append(self._cert(c, users.get(self._path(c), [])))
        for k in keys:
            assets.append(self._key(k, users.get(self._path(k), [])))
        return assets

    def _version(self) -> dict[str, str]:
        """Product, version and build from /mgmt/tm/sys/version; empty if the account may not read it."""
        try:
            data = self._get("/mgmt/tm/sys/version")
        except (RuntimeError, requests.RequestException) as exc:
            log.info("[%s] sys/version not read: %s", self.name, exc)
            self.coverage.optional("sys/version")
            return {}
        for entry in (data.get("entries") or {}).values():
            stats = (entry.get("nestedStats") or {}).get("entries") or {}
            got = {k.lower(): str((v or {}).get("description", "")) for k, v in stats.items()}
            if got.get("version"):
                return {k: got[k] for k in ("product", "version", "build", "edition") if got.get(k)}
        return {}

    @staticmethod
    def _path(item: dict) -> str:
        return str(item.get("fullPath") or f"/{item.get('partition', 'Common')}/{item.get('name')}")

    def _usage(self) -> dict[str, list[dict[str, str]]]:
        """certificate or key fullPath -> used_by entries for the virtual servers that serve it."""
        profiles: dict[str, list[str]] = {}  # profile fullPath -> cert and key paths
        for kind in ("client-ssl", "server-ssl"):
            try:
                items = self._get(f"/mgmt/tm/ltm/profile/{kind}").get("items") or []
            except (RuntimeError, requests.RequestException) as exc:
                log.info("[%s] profile %s not read: %s", self.name, kind, exc)
                self.coverage.optional(f"ltm/profile/{kind}")
                continue
            for p in items:
                files = [x for ckc in p.get("certKeyChain") or [] for x in (ckc.get("cert"), ckc.get("key"))]
                files += [p.get("cert"), p.get("key")]
                profiles[self._path(p)] = sorted({str(f) for f in files if f and f != "none"})
        try:
            virtuals = self._get("/mgmt/tm/ltm/virtual", {"expandSubcollections": "true"}).get("items") or []
        except (RuntimeError, requests.RequestException) as exc:
            log.info("[%s] virtual servers not read: %s", self.name, exc)
            self.coverage.optional("ltm/virtual")
            return {}
        out: dict[str, list[dict[str, str]]] = {}
        for v in virtuals:
            refs = ((v.get("profilesReference") or {}).get("items")) or []
            for ref in refs:
                ppath = str(ref.get("fullPath") or f"/{ref.get('partition', 'Common')}/{ref.get('name')}")
                for f in profiles.get(ppath, []):
                    entry = {
                        "type": "virtual-server",
                        "id": self._path(v),
                        "via": f"{ref.get('context', 'profile')} {ppath} on {v.get('destination', '?')}",
                    }
                    if entry not in out.setdefault(f, []):
                        out[f].append(entry)  # fmt: skip
        return out

    def _common(self, item: dict) -> dict[str, Any]:
        path = self._path(item)
        return {
            "native_id": path,
            "location": f"{self.host} {path}",
            "created": _time(item.get("createTime")),
            "extra": {
                "partition": item.get("partition") or path.strip("/").split("/")[0],
                "bigip": self.host,
                **(
                    {"bigip_version": self.version["version"], "bigip_build": self.version.get("build")}
                    if getattr(self, "version", None)
                    else {}
                ),
            },  # fmt: skip
        }

    def _cert(self, c: dict, used_by: list[dict[str, str]]) -> CryptoAsset:
        size = int(c["certificateKeySize"]) if c.get("certificateKeySize") else None
        crv, size = curve(c.get("certificateKeyCurveName"), size)
        expires = _time(c.get("expirationDate"))
        subject, issuer = c.get("subject"), c.get("issuer")
        base = self._common(c)
        base["extra"].update({"serial": c.get("serialNumber"), "sans": _sans(c.get("subjectAlternativeName")),
                              "is_bundle": str(c.get("isBundle", "false")).lower() == "true",
                              "virtual_servers": sorted({u["id"] for u in used_by})})  # fmt: skip
        return self.asset(
            kind=KIND_CERTIFICATE,
            name=common_name(subject) or str(c.get("name")),
            algorithm=key_algorithm(c.get("keyType")),
            key_size=size,
            curve=crv,
            key_type="public-key",
            purposes=["verify"],
            expires=expires,
            state=STATE_UNKNOWN
            if expires is None
            else (STATE_ACTIVE if expires > datetime.now(UTC) else STATE_DEACTIVATED),  # fmt: skip
            subject=subject,
            issuer=issuer,
            self_signed=bool(subject) and subject == issuer,
            fingerprint_sha256=fingerprint_sha256(c.get("fingerprint")),
            used_by=used_by,
            **base,
        )

    def _key(self, k: dict, used_by: list[dict[str, str]]) -> CryptoAsset:
        size = int(k["keySize"]) if k.get("keySize") else None
        crv, size = curve(k.get("curveName"), size)
        security = str(k.get("securityType") or "normal")
        hardware = security.lower() in HARDWARE_SECURITY
        base = self._common(k)
        base["extra"].update({"security_type": security, "virtual_servers": sorted({u["id"] for u in used_by})})
        if security.lower() == "normal":
            base["extra"]["in_clear"] = True  # a file on the appliance with no passphrase
        return self.asset(
            kind=KIND_KEY,
            name=str(k.get("name")),
            algorithm=key_algorithm(k.get("keyType")),
            key_size=size,
            curve=crv,
            key_type="private-key",
            purposes=["sign", "decrypt"],
            state=STATE_ACTIVE if used_by else STATE_UNKNOWN,
            hardware_backed=hardware,
            exportable=not hardware,
            used_by=used_by,
            **base,
        )
