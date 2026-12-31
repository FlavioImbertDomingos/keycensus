"""Terraform and OpenTofu plans and state: the cryptography the infrastructure code creates, before it is deployed.

keycensus reads files and runs nothing. Make the files with Terraform or OpenTofu itself:

    terraform plan -out plan.bin && terraform show -json plan.bin > plan.json     # what the next apply makes
    terraform show -json > state.json                                              # what the last apply made
    tofu plan -out plan.bin && tofu show -json plan.bin > plan.json                # the same with OpenTofu

A `terraform.tfstate` file (state format 4, local or pulled with `terraform state pull`) is read as it is.

What each resource becomes:

* `tls_private_key` (and the private key of `acme_certificate` and of a certificate imported into ACM): a key,
  flagged `extra.terraform.secret_in_state`, because Terraform keeps the private key in plain text in the state
  and in the plan. The `terraform-state-private-key` rule reports it;
* `tls_self_signed_cert`, `tls_locally_signed_cert`, `acme_certificate`, `aws_acm_certificate`: certificates,
  read from the PEM when the state or plan holds it, otherwise from the configuration (the key algorithm of the
  `tls_private_key` the certificate refers to, the validity period, ACM's `key_algorithm`);
* `aws_kms_key`, `aws_kms_external_key`, `azurerm_key_vault_key`, `google_kms_crypto_key`,
  `vault_transit_secret_backend_key`: keys, with their algorithm, size, purposes and whether rotation is on;
* TLS settings, as protocol assets with the versions they accept and, where the provider says, whether the key
  exchange is post-quantum hybrid: `aws_lb_listener` (ALB and NLB security policies, `-PQ-` policies are hybrid),
  `aws_cloudfront_distribution` (viewer policy, hybrid for TLS 1.3 viewers on every policy, and the TLS versions
  allowed to each custom origin), `aws_api_gateway_domain_name`, `aws_api_gateway_rest_api` and
  `aws_apigatewayv2_domain_name` (`SecurityPolicy_*_PQ_*` policies are hybrid), `azurerm_application_gateway`,
  `google_compute_ssl_policy`, and the minimum TLS version of Azure storage accounts, App Service and Function
  apps, SQL servers, Redis caches and Front Door custom domains.

Resources a plan deletes are left out. Each asset records its address, the action the plan takes (create,
update, replace, no-op; "state" for a state file) and the file in `extra.terraform`. Secret values are never
kept: only whether the state holds one.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ..model import (
    ALG_AES,
    ALG_EC,
    ALG_ED25519,
    ALG_RSA,
    ALG_UNKNOWN,
    KIND_CERTIFICATE,
    KIND_KEY,
    KIND_PROTOCOL,
    STATE_ACTIVE,
    STATE_DEACTIVATED,
    CryptoAsset,
)
from .aws_kms import KEY_SPECS, USAGE_PURPOSES
from .base import GAP_UNAVAILABLE, Collector, gap_kind
from .gcp_kms import PURPOSES as GCP_PURPOSES
from .gcp_kms import normalise_algorithm as gcp_algorithm
from .vault import TRANSIT_TYPES
from .x509util import certificate_fields, spki_sha256

log = logging.getLogger(__name__)

SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__"}
VERSIONS = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
HYBRID = "X25519MLKEM768"
_EC_CURVES = {"P224": ("P-224", 224), "P256": ("P-256", 256), "P384": ("P-384", 384), "P521": ("P-521", 521)}
_ACM_KEYS = {"RSA_1024": (ALG_RSA, 1024, None), "RSA_2048": (ALG_RSA, 2048, None), "RSA_3072": (ALG_RSA, 3072, None),
             "RSA_4096": (ALG_RSA, 4096, None), "EC_prime256v1": (ALG_EC, 256, "P-256"),
             "EC_secp384r1": (ALG_EC, 384, "P-384"), "EC_secp521r1": (ALG_EC, 521, "P-521")}  # fmt: skip
_AZURE_CURVES = {"P-256": ("P-256", 256), "P-384": ("P-384", 384), "P-521": ("P-521", 521),
                 "P-256K": ("secp256k1", 256)}  # fmt: skip
_AZURE_OPS = {"encrypt": "encrypt", "decrypt": "decrypt", "sign": "sign", "verify": "verify",
              "wrapKey": "wrap", "unwrapKey": "unwrap"}  # fmt: skip
# Azure Application Gateway predefined policies: (lowest version, offers TLS 1.3)
_APPGW = {"AppGwSslPolicy20150501": ("TLSv1", False), "AppGwSslPolicy20170401": ("TLSv1.1", False),
          "AppGwSslPolicy20170401S": ("TLSv1.2", False), "AppGwSslPolicy20220101": ("TLSv1.2", True),
          "AppGwSslPolicy20220101S": ("TLSv1.2", True)}  # fmt: skip
# Resources with nothing but a minimum TLS version: type -> (path to the setting, the provider's default)
_MIN_TLS = {
    "azurerm_storage_account": (("min_tls_version",), "TLS1_2"),
    "azurerm_linux_web_app": (("site_config", "minimum_tls_version"), "1.2"),
    "azurerm_windows_web_app": (("site_config", "minimum_tls_version"), "1.2"),
    "azurerm_linux_function_app": (("site_config", "minimum_tls_version"), "1.2"),
    "azurerm_windows_function_app": (("site_config", "minimum_tls_version"), "1.2"),
    "azurerm_mssql_server": (("minimum_tls_version",), "1.2"),
    "azurerm_redis_cache": (("minimum_tls_version",), "1.2"),
    "azurerm_cdn_frontdoor_custom_domain": (("tls", "minimum_tls_version"), "TLS12"),
}


def tls_version(value: Any) -> str | None:
    """TLSv1.2 for TLS1_2, TLS_1_2, TLSv1_2, TLS12, 1.2 and the like; TLSv1 for 1.0."""
    m = re.search(r"1[._]?([0-3])(?!\d)", str(value or "").replace("TLSv1_2016", "TLSv1.0"))
    if not m:
        return None
    return VERSIONS[int(m.group(1))]


def below(lowest: str | None) -> list[str]:
    """The deprecated versions a setting still accepts when `lowest` is its minimum."""
    if lowest == "SSLv3":
        return ["SSLv3", "TLSv1", "TLSv1.1"]
    if lowest not in VERSIONS:
        return []
    return [v for v in ("TLSv1", "TLSv1.1") if VERSIONS.index(v) >= VERSIONS.index(lowest)]


def elb_policy(name: str) -> tuple[str, bool, bool] | None:
    """(lowest version, offers TLS 1.3, hybrid post-quantum) for an ELB security policy name."""
    n = str(name or "")
    if not n.startswith("ELBSecurityPolicy"):
        return None
    pq = "-PQ-" in n
    m = re.search(r"TLS13-1-([0-3])", n)
    if m:
        return VERSIONS[int(m.group(1))], True, pq
    m = re.search(r"(?:TLS|FS)-1-([0-2])", n)
    if m:
        return VERSIONS[int(m.group(1))], False, pq
    return "TLSv1", False, pq  # ELBSecurityPolicy-2016-08, -2015-05, -FS-2018-06 ...


def apigw_policy(name: str) -> tuple[str, bool, bool] | None:
    """(lowest version, offers TLS 1.3, hybrid) for an API Gateway security policy. The legacy TLS_1_0 and
    TLS_1_2 policies accept TLS 1.3 too, without post-quantum key exchange."""
    n = str(name or "")
    if n in ("TLS_1_0", "TLS_1_2"):
        return ("TLSv1" if n == "TLS_1_0" else "TLSv1.2"), True, False
    m = re.match(r"SecurityPolicy_TLS13_1_([0-3])", n)
    if m:
        return VERSIONS[int(m.group(1))], True, "_PQ_" in n
    if n.startswith("SecurityPolicy_TLS13"):  # SecurityPolicy_TLS13_2025_EDGE
        return "TLSv1.3", True, "_PQ_" in n
    return None


def cloudfront_policy(name: str) -> tuple[str, bool, bool] | None:
    """CloudFront viewer policies. Every policy offers TLS 1.3 and, since September 2025, hybrid ML-KEM to
    TLS 1.3 viewers."""
    n = str(name or "")
    table = {"SSLv3": "SSLv3", "TLSv1": "TLSv1", "TLSv1_2016": "TLSv1", "TLSv1.1_2016": "TLSv1.1"}
    if n in table:
        return table[n], True, True
    if n.startswith("TLSv1.2_"):
        return "TLSv1.2", True, True
    if n.startswith("TLSv1.3_"):
        return "TLSv1.3", True, True
    return None


def _get(values: dict, path: tuple[str, ...]) -> Any:
    """values['site_config'][0]['minimum_tls_version'] for ('site_config', 'minimum_tls_version'): nested blocks
    are lists of one in plan and state JSON."""
    cur: Any = values
    for p in path:
        if isinstance(cur, list):
            cur = cur[0] if cur else None
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _block(values: dict, name: str) -> dict:
    v = values.get(name)
    if isinstance(v, list):
        v = v[0] if v else None
    return v if isinstance(v, dict) else {}


def _date(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


class TerraformCollector(Collector):
    type_name = "terraform"

    def collect(self) -> list[CryptoAsset]:
        paths = [Path(str(p)).expanduser() for p in self.opt.get("paths") or []]
        if not paths:
            raise ValueError("terraform source needs 'paths': plan or state JSON files, terraform.tfstate files, "
                             "or folders that hold them")  # fmt: skip
        files: list[Path] = []
        missing: list[Path] = []
        for p in paths:
            if p.is_file():
                files.append(p)
            elif p.is_dir():
                files += self._find(p, int(self.opt.get("depth", 4)))
            else:
                missing.append(p)
        self.coverage.expect("files", len(files) + len(missing))
        for p in missing:
            self.coverage.gap("files", str(p), "no such path", GAP_UNAVAILABLE)
        assets: list[CryptoAsset] = []
        for f in files:
            try:
                assets += self._read(json.loads(f.read_text(encoding="utf-8")), f)
                self.coverage.ok("files")
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                log.warning("[%s] %s: %s", self.name, f, exc)
                self.coverage.gap("files", str(f), str(exc), gap_kind(exc))
        return assets

    @staticmethod
    def _find(root: Path, depth: int) -> list[Path]:
        out: list[Path] = []

        def walk(d: Path, left: int) -> None:
            try:
                entries = sorted(d.iterdir())
            except OSError:
                return
            for e in entries:
                if e.is_dir():
                    if left > 0 and e.name not in SKIP_DIRS:
                        walk(e, left - 1)
                elif e.name.endswith((".tfstate", ".json")) and TerraformCollector._looks_like_terraform(e):
                    out.append(e)

        walk(root, depth)
        return out

    @staticmethod
    def _looks_like_terraform(p: Path) -> bool:
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                head = fh.read(2048)
        except OSError:
            return False
        return '"terraform_version"' in head or '"format_version"' in head and '"resource' in head

    # ------------------------------------------------------------ one file
    def _read(self, doc: dict, path: Path) -> list[CryptoAsset]:
        """Plan JSON (resource_changes), state JSON (values.root_module), or a raw tfstate (resources)."""
        if not isinstance(doc, dict):
            raise ValueError("not a Terraform or OpenTofu JSON document")
        self.file = path
        self.when = _date(doc.get("timestamp"))
        self.refs = self._references(doc.get("configuration") or {})
        rows: list[tuple[str, str, dict, str]] = []  # address, type, values, action
        if "resource_changes" in doc:
            self.kind = "plan"
            for rc in doc["resource_changes"]:
                actions = (rc.get("change") or {}).get("actions") or []
                after = (rc.get("change") or {}).get("after")
                if rc.get("mode") != "managed" or after is None or actions == ["delete"]:
                    continue
                action = "replace" if "delete" in actions and "create" in actions else (actions or ["no-op"])[0]
                rows.append((rc["address"], rc["type"], after, action))
        elif isinstance(doc.get("values"), dict):
            self.kind = "state"

            def walk(module: dict) -> None:
                for r in module.get("resources") or []:
                    if r.get("mode") == "managed":
                        rows.append((r["address"], r["type"], r.get("values") or {}, "state"))
                for child in module.get("child_modules") or []:
                    walk(child)

            walk(doc["values"].get("root_module") or {})
        elif isinstance(doc.get("resources"), list) and doc.get("version") == 4:
            self.kind = "state"
            for r in doc["resources"]:
                if r.get("mode") != "managed":
                    continue
                base = f"{r['module']}.{r['type']}.{r['name']}" if r.get("module") else f"{r['type']}.{r['name']}"
                for inst in r.get("instances") or []:
                    key = inst.get("index_key")
                    addr = base if key is None else f"{base}[{json.dumps(key)}]"
                    rows.append((addr, r["type"], inst.get("attributes") or {}, "state"))
        else:
            raise ValueError("not a Terraform or OpenTofu plan or state (no resource_changes, values or resources)")
        self.keys: dict[str, dict] = {}  # tls_private_key address -> algorithm fields, for certificates
        out: list[CryptoAsset] = []
        self.requests: dict[str, dict] = {}  # tls_cert_request address -> its values
        first = {"tls_private_key": 0, "tls_cert_request": 1}
        for addr, rtype, values, action in sorted(rows, key=lambda r: first.get(r[1], 2)):
            if rtype == "tls_cert_request":
                self.requests[addr] = values
                continue
            handler = getattr(self, "_" + rtype, None)
            if handler is None and rtype in _MIN_TLS:
                handler = self._min_tls
            if handler is None:
                continue
            try:
                out += [a for a in handler(addr, rtype, values, action) if a is not None]
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                log.warning("[%s] %s %s: %s", self.name, path.name, addr, exc)
        return out

    @staticmethod
    def _references(config: dict) -> dict[str, dict[str, list[str]]]:
        """Resource address -> attribute -> the resources it refers to, for the attributes that carry a key or a
        certificate request, from the plan's configuration."""
        out: dict[str, dict[str, list[str]]] = {}

        def walk(module: dict, prefix: str) -> None:
            for r in module.get("resources") or []:
                expr = r.get("expressions") or {}
                refs = {attr: [prefix + x for x in (expr.get(attr) or {}).get("references") or []]
                        for attr in ("private_key_pem", "cert_request_pem")}  # fmt: skip
                if any(refs.values()):
                    out[prefix + r["address"]] = refs
            for name, call in (module.get("module_calls") or {}).items():
                walk(call.get("module") or {}, f"{prefix}module.{name}.")

        walk(config.get("root_module") or {}, "")
        return out

    # ------------------------------------------------------------ helpers
    def _common(self, addr: str, rtype: str, action: str, **extra: Any) -> dict[str, Any]:
        info = {"address": addr, "type": rtype, "action": action, "file": str(self.file), "from": self.kind, **extra}
        return {
            "native_id": f"{self.file.name}#{addr}",
            "location": f"{addr} ({self.file.name})",
            "state": STATE_ACTIVE,
            "extra": {"terraform": info},
        }

    def _protocol(self, addr: str, rtype: str, action: str, name: str, lowest: str | None, has13: bool | None,
                  pq: bool | None, setting: str, fix: str | None = None, default: bool = False,
                  version_fix: str | None = None) -> CryptoAsset:  # fmt: skip
        fields = self._common(addr, rtype, action, setting=setting, **({"default": True} if default else {}))
        weak = below(lowest)
        if weak:
            attr = setting.split(" = ")[0]
            fields["extra"]["version_fix"] = version_fix or fix or f"In {addr}, raise {attr} to TLS 1.2 or later."
        version = "TLSv1.3" if lowest == "TLSv1.3" or has13 else ("TLSv1.2" if has13 is False else None)
        if has13 is not None:
            fields["extra"]["client_offered_tls13"] = True
        kex = None
        if pq is not None and version:
            # without TLS 1.3 there is no hybrid: TLS 1.2 key exchange is ECDHE, and the load balancers use P-256
            kex = HYBRID if pq and version == "TLSv1.3" else ("x25519" if version == "TLSv1.3" else "secp256r1")
            fields["extra"]["key_exchange"] = {
                "probe": "configuration", **({"fix": fix} if fix and not pq else {}),
                "note": f"From the setting {setting}, not from a handshake: what a client that offers "
                        f"{HYBRID} gets.",
            }  # fmt: skip
        return self.asset(kind=KIND_PROTOCOL, name=name, protocol="TLS", protocol_version=version,
                          weak_versions_accepted=weak, key_exchange=kex, **fields)  # fmt: skip

    def _secret_key(self, addr: str, rtype: str, action: str, alg: dict, what: str) -> CryptoAsset:
        fields = self._common(addr, rtype, action, secret_in_state=True, secret=what)
        return self.asset(kind=KIND_KEY, name=f"{addr} private key" if what != "private_key_pem" else addr,
                          key_type="private-key", algorithm=alg.get("algorithm", ALG_UNKNOWN),
                          key_size=alg.get("key_size"), curve=alg.get("curve"), exportable=True,
                          hardware_backed=False, purposes=["sign"], **fields)  # fmt: skip

    def _target(self, addr: str, attr: str, known: dict) -> str | None:
        """The resource in `known` that `addr`'s `attr` refers to (tls_private_key.ca for
        tls_private_key.ca.private_key_pem, with or without an index)."""
        for ref in (self.refs.get(addr) or {}).get(attr, []):
            for target in (ref, re.sub(r"\.[a-z_]+$", "", ref)):
                for t in (target, re.sub(r"\[[^]]*\]$", "", target)):
                    if t in known:
                        return t
        return None

    def _cert_from_pem(self, pem: Any, addr: str, rtype: str, action: str) -> CryptoAsset | None:
        if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
            return None
        cert = x509.load_pem_x509_certificate(pem.encode())
        fields = certificate_fields(cert)
        common = self._common(addr, rtype, action)
        fields["extra"].update(common.pop("extra"))
        common.pop("state")
        return self.asset(**fields, **common)

    # ------------------------------------------------------------ tls provider
    def _tls_private_key(self, addr, rtype, v, action):
        alg = str(v.get("algorithm") or "RSA").upper()
        if alg == "RSA":
            fields = {"algorithm": ALG_RSA, "key_size": int(v.get("rsa_bits") or 2048), "curve": None}
        elif alg == "ECDSA":
            curve, size = _EC_CURVES.get(str(v.get("ecdsa_curve") or "P224").upper(), (None, None))
            fields = {"algorithm": ALG_EC, "key_size": size, "curve": curve}
        elif alg == "ED25519":
            fields = {"algorithm": ALG_ED25519, "key_size": 256, "curve": "Ed25519"}
        else:
            fields = {"algorithm": ALG_UNKNOWN, "key_size": None, "curve": None}
        self.keys[addr] = fields
        key = self._secret_key(addr, rtype, action, fields, "private_key_pem")
        pub = v.get("public_key_pem")
        if isinstance(pub, str) and "BEGIN PUBLIC KEY" in pub:  # links the key to the certificates made from it
            key.public_key_sha256 = spki_sha256(serialization.load_pem_public_key(pub.encode()))
        yield key

    def _tls_self_signed_cert(self, addr, rtype, v, action):
        asset = self._cert_from_pem(v.get("cert_pem"), addr, rtype, action)
        if asset is None:
            asset = self._planned_cert(addr, rtype, v, action, self_signed=True)
        yield asset

    def _tls_locally_signed_cert(self, addr, rtype, v, action):
        asset = self._cert_from_pem(v.get("cert_pem"), addr, rtype, action)
        if asset is None:
            asset = self._planned_cert(addr, rtype, v, action, self_signed=False)
        yield asset

    def _planned_cert(self, addr, rtype, v, action, self_signed: bool) -> CryptoAsset:
        """A certificate the next apply makes: its key from the tls_private_key it refers to."""
        alg = {"algorithm": ALG_UNKNOWN, "key_size": None, "curve": None}
        holder, subject = addr, _block(v, "subject")
        if not self_signed:  # the key is the certificate request's: follow cert_request_pem to its private_key_pem
            holder = self._target(addr, "cert_request_pem", self.requests) or ""
            subject = _block(self.requests.get(holder) or {}, "subject")
        key_ref = self._target(holder, "private_key_pem", self.keys)
        if key_ref:
            alg = self.keys[key_ref]
        if alg["algorithm"] == ALG_UNKNOWN and v.get("key_algorithm"):
            family = {"RSA": ALG_RSA, "ECDSA": ALG_EC, "ED25519": ALG_ED25519}
            alg = {
                "algorithm": family.get(str(v["key_algorithm"]).upper(), ALG_UNKNOWN),
                "key_size": None,
                "curve": None,
            }
        hours = v.get("validity_period_hours")
        created = _date(v.get("validity_start_time")) or self.when
        expires = _date(v.get("validity_end_time")) or (created + timedelta(hours=int(hours))
                                                        if created and hours else None)  # fmt: skip
        fields = self._common(addr, rtype, action, **({"private_key": key_ref} if key_ref else {}),
                              **({"validity_hours": int(hours)} if hours else {}))  # fmt: skip
        fields["extra"]["is_ca"] = bool(v.get("is_ca_certificate"))
        name = subject.get("common_name") or addr
        return self.asset(kind=KIND_CERTIFICATE, name=str(name), key_type="public-key", created=created,
                          expires=expires, self_signed=self_signed, subject=f"CN={name}" if subject else None,
                          **alg, **fields)  # fmt: skip

    def _acme_certificate(self, addr, rtype, v, action):
        cert = self._cert_from_pem(v.get("certificate_pem"), addr, rtype, action)
        kt = str(v.get("key_type") or "2048")
        alg = ({"algorithm": ALG_EC, "key_size": int(kt[1:]), "curve": f"P-{kt[1:]}"} if kt.startswith("P")
               else {"algorithm": ALG_RSA, "key_size": int(kt) if kt.isdigit() else None, "curve": None})  # fmt: skip
        if cert is None:
            if v.get("certificate_request_pem"):  # the key is the request's, which the plan does not describe
                alg = {"algorithm": ALG_UNKNOWN, "key_size": None, "curve": None}
            fields = self._common(addr, rtype, action)
            cert = self.asset(kind=KIND_CERTIFICATE, name=str(v.get("common_name") or addr), key_type="public-key",
                              **alg, **fields)  # fmt: skip
        yield cert
        if not v.get("certificate_request_pem"):  # with a CSR the private key stays outside Terraform
            yield self._secret_key(addr, rtype, action, {"algorithm": cert.algorithm, "key_size": cert.key_size,
                                                         "curve": cert.curve}, "private_key_pem")  # fmt: skip

    # ------------------------------------------------------------ key stores
    def _aws_kms_key(self, addr, rtype, v, action):
        spec = str(v.get("key_spec") or v.get("customer_master_key_spec") or "SYMMETRIC_DEFAULT")
        alg, size, curve = KEY_SPECS.get(spec, (ALG_UNKNOWN, None, None))
        symmetric = spec == "SYMMETRIC_DEFAULT"
        fields = self._common(addr, rtype, action, key_spec=spec, multi_region=bool(v.get("multi_region")))
        if v.get("is_enabled") is False:
            fields["state"] = STATE_DEACTIVATED
        yield self.asset(kind=KIND_KEY, name=addr, algorithm=alg, key_size=size, curve=curve,
                         key_type="secret-key" if symmetric or spec.startswith("HMAC") else "private-key",
                         purposes=USAGE_PURPOSES.get(str(v.get("key_usage") or "ENCRYPT_DECRYPT"), []),
                         rotation_enabled=bool(v.get("enable_key_rotation")) if symmetric else None,
                         exportable=False, hardware_backed=True, fips_validated=True, **fields)  # fmt: skip

    def _aws_kms_external_key(self, addr, rtype, v, action):
        fields = self._common(addr, rtype, action, key_spec="SYMMETRIC_DEFAULT", imported=True)
        yield self.asset(kind=KIND_KEY, name=addr, algorithm=ALG_AES, key_size=256, key_type="secret-key",
                         purposes=USAGE_PURPOSES.get(str(v.get("key_usage") or "ENCRYPT_DECRYPT"), []),
                         expires=_date(v.get("valid_to")), exportable=True, hardware_backed=True,
                         **fields)  # fmt: skip

    def _azurerm_key_vault_key(self, addr, rtype, v, action):
        kty = str(v.get("key_type") or "")
        hsm = kty.endswith("-HSM")
        if kty.startswith("RSA"):
            alg, size, curve = ALG_RSA, v.get("key_size"), None
        elif kty.startswith("EC"):
            curve, size = _AZURE_CURVES.get(str(v.get("curve") or "P-256"), (None, None))
            alg = ALG_EC
        else:
            alg, size, curve = ALG_AES if kty.startswith("oct") else ALG_UNKNOWN, v.get("key_size"), None
        ops = [_AZURE_OPS[o] for o in v.get("key_opts") or [] if o in _AZURE_OPS]
        fields = self._common(addr, rtype, action, key_type=kty)
        yield self.asset(kind=KIND_KEY, name=str(v.get("name") or addr), algorithm=alg,
                         key_size=int(size) if size else None, curve=curve,
                         key_type="secret-key" if alg == ALG_AES else "private-key", purposes=sorted(set(ops)),
                         expires=_date(v.get("expiration_date")), rotation_enabled=bool(_block(v, "rotation_policy")),
                         hardware_backed=hsm, fips_validated=hsm or None, **fields)  # fmt: skip

    def _google_kms_crypto_key(self, addr, rtype, v, action):
        tmpl = _block(v, "version_template")
        name = str(tmpl.get("algorithm") or "GOOGLE_SYMMETRIC_ENCRYPTION")
        alg, size, curve, _hash = gcp_algorithm(name)
        level = str(tmpl.get("protection_level") or "SOFTWARE")
        purpose = str(v.get("purpose") or "ENCRYPT_DECRYPT")
        symmetric = purpose == "ENCRYPT_DECRYPT"
        fields = self._common(addr, rtype, action, algorithm=name, protection_level=level)
        yield self.asset(kind=KIND_KEY, name=str(v.get("name") or addr), algorithm=alg, key_size=size, curve=curve,
                         key_type="secret-key" if symmetric or purpose == "MAC" else "private-key",
                         purposes=GCP_PURPOSES.get(purpose, []),
                         rotation_enabled=bool(v.get("rotation_period")) if symmetric else None,
                         hardware_backed=level in ("HSM", "HSM_SINGLE_TENANT"), exportable=level.startswith("EXTERNAL"),
                         **fields)  # fmt: skip

    def _vault_transit_secret_backend_key(self, addr, rtype, v, action):
        kt = str(v.get("type") or "aes256-gcm96")
        alg, size, curve = TRANSIT_TYPES.get(kt, (ALG_UNKNOWN, None, None))
        fields = self._common(addr, rtype, action, transit_type=kt)
        symmetric = alg in (ALG_AES, "ChaCha20", "HMAC") or kt.startswith(("aes", "chacha", "xchacha", "hmac"))
        yield self.asset(kind=KIND_KEY, name=f"{v.get('backend') or 'transit'}/{v.get('name') or addr}",
                         algorithm=alg, key_size=size, curve=curve,
                         key_type="secret-key" if symmetric else "private-key",
                         purposes=["encrypt", "decrypt"] if symmetric else ["sign", "verify"],
                         rotation_enabled=bool(v.get("auto_rotate_period")),
                         exportable=bool(v.get("exportable")), **fields)  # fmt: skip

    # ------------------------------------------------------------ certificates
    def _aws_acm_certificate(self, addr, rtype, v, action):
        cert = self._cert_from_pem(v.get("certificate_body"), addr, rtype, action)
        if cert is None:
            alg, size, curve = _ACM_KEYS.get(str(v.get("key_algorithm") or "RSA_2048"), (ALG_UNKNOWN, None, None))
            fields = self._common(addr, rtype, action, key_algorithm=str(v.get("key_algorithm") or "RSA_2048"))
            cert = self.asset(kind=KIND_CERTIFICATE, name=str(v.get("domain_name") or addr), key_type="public-key",
                              algorithm=alg, key_size=size, curve=curve, **fields)  # fmt: skip
        yield cert
        if v.get("private_key"):  # an imported certificate: Terraform holds its private key
            yield self._secret_key(addr, rtype, action, {"algorithm": cert.algorithm, "key_size": cert.key_size,
                                                         "curve": cert.curve}, "private_key")  # fmt: skip

    # ------------------------------------------------------------ TLS settings
    def _aws_lb_listener(self, addr, rtype, v, action):
        if str(v.get("protocol") or "").upper() not in ("HTTPS", "TLS"):
            return
        policy = v.get("ssl_policy")
        default = not policy
        policy = policy or "ELBSecurityPolicy-2016-08"
        parsed = elb_policy(policy)
        if parsed is None:
            return
        lowest, has13, pq = parsed
        fix = f'Set ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" on {addr} (or another -PQ- policy).'
        yield self._protocol(addr, rtype, action, f"{addr} (port {v.get('port') or '?'})", lowest, has13, pq,
                             f"ssl_policy = {policy}" + (" (AWS's default when none is set)" if default else ""),
                             fix, default)  # fmt: skip

    _aws_alb_listener = _aws_lb_listener

    def _aws_cloudfront_distribution(self, addr, rtype, v, action):
        vc = _block(v, "viewer_certificate")
        default_cert = bool(vc.get("cloudfront_default_certificate"))
        policy = "TLSv1" if default_cert else str(vc.get("minimum_protocol_version") or "TLSv1")
        parsed = cloudfront_policy(policy)
        if parsed:
            note = " (the default certificate allows TLSv1)" if default_cert else ""
            yield self._protocol(addr, rtype, action, f"{addr} (viewers)", *parsed,
                                 f"minimum_protocol_version = {policy}{note}",
                                 version_fix=f'Set viewer_certificate.minimum_protocol_version = "TLSv1.2_2021" (or '
                                             f'"TLSv1.3_2025") in {addr}; the CloudFront default certificate '
                                             "always allows TLSv1, so this needs your own certificate.")  # fmt: skip
        for origin in v.get("origin") or []:
            custom = _block(origin, "custom_origin_config")
            protos = custom.get("origin_ssl_protocols") or []
            if not custom or str(custom.get("origin_protocol_policy")) == "http-only" or not protos:
                continue
            versions = [tls_version(p) or str(p) for p in protos]
            order = ["SSLv3", *VERSIONS]
            lowest = min(versions, key=lambda x: order.index(x) if x in order else 9)
            asset = self._protocol(addr, rtype, action, f"{addr} (origin {origin.get('origin_id') or ''})".strip(),
                                   lowest, None, None, f"origin_ssl_protocols = {', '.join(map(str, protos))}",
                                   version_fix=f'Set origin_ssl_protocols = ["TLSv1.2"] for origin '
                                               f"{origin.get('origin_id')} in {addr}.")  # fmt: skip
            asset.extra["terraform"]["origin"] = origin.get("domain_name")
            yield asset

    def _aws_api_gateway_domain_name(self, addr, rtype, v, action):
        policy = str(v.get("security_policy") or "TLS_1_2")
        parsed = apigw_policy(policy)
        if parsed:
            yield self._protocol(addr, rtype, action, str(v.get("domain_name") or addr), *parsed,
                                 f"security_policy = {policy}",
                                 f'Set security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09" and '
                                 f"endpoint_access_mode on {addr}.", not v.get("security_policy"))  # fmt: skip

    def _aws_api_gateway_rest_api(self, addr, rtype, v, action):
        if v.get("security_policy"):
            yield from self._aws_api_gateway_domain_name(addr, rtype, {**v, "domain_name": v.get("name")}, action)

    def _aws_apigatewayv2_domain_name(self, addr, rtype, v, action):
        cfg = _block(v, "domain_name_configuration")
        yield from self._aws_api_gateway_domain_name(
            addr, rtype, {"domain_name": v.get("domain_name"), "security_policy": cfg.get("security_policy")}, action
        )

    def _azurerm_application_gateway(self, addr, rtype, v, action):
        sp = _block(v, "ssl_policy")
        if not sp:
            return
        name = sp.get("policy_name")
        if name in _APPGW:
            lowest, has13 = _APPGW[name]
            setting = f"policy_name = {name}"
        else:
            lowest = tls_version(sp.get("min_protocol_version"))
            if lowest is None:
                return
            has13 = True if lowest == "TLSv1.3" else None
            setting = f"min_protocol_version = {sp.get('min_protocol_version')}"
        yield self._protocol(addr, rtype, action, str(v.get("name") or addr), lowest, has13, None, setting,
                             version_fix=f'Set ssl_policy {{ policy_type = "Predefined", policy_name = '
                                         f'"AppGwSslPolicy20220101S" }} in {addr} (TLS 1.2 and 1.3).')  # fmt: skip

    def _google_compute_ssl_policy(self, addr, rtype, v, action):
        lowest = tls_version(v.get("min_tls_version") or "TLS_1_0")
        yield self._protocol(addr, rtype, action, str(v.get("name") or addr), lowest, True, None,
                             f"min_tls_version = {v.get('min_tls_version') or 'TLS_1_0 (default)'}")  # fmt: skip

    def _min_tls(self, addr, rtype, v, action):
        path, default = _MIN_TLS[rtype]
        value = _get(v, path)
        lowest = tls_version(value or default)
        if lowest is None:
            return
        yield self._protocol(addr, rtype, action, str(v.get("name") or addr), lowest,
                             True if lowest == "TLSv1.3" else None, None,
                             f"{path[-1]} = {value or default}" + ("" if value else " (default)"),
                             default=not value)  # fmt: skip
