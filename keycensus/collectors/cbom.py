"""CycloneDX CBOMs made by other tools, read into the inventory.

Scanners, build plugins and vendors publish Cryptography Bills of Materials (CycloneDX 1.6 and 1.7). This
source reads them so their certificates, keys, protocols and algorithms go through the same policy, findings
and migration plan as everything keycensus finds itself:

* `certificate` components become certificates: subject, issuer, validity, the public key's algorithm and
  size (from the linked public key or algorithm), the signature algorithm and its hash, and the SHA-256 of
  the public key when the CBOM carries it, so a certificate another tool listed and one keycensus found are
  recognised as the same (keycensus.identity);
* `related-crypto-material` components of type private-key, public-key, secret-key or key become keys, with
  their algorithm, size, curve, dates, state and whether an HSM holds them. A public key that only describes
  a certificate's subject key is part of that certificate, not a key of its own. Other material (passwords,
  tokens, nonces, salts …) is counted and left out. Key values are never kept;
* `protocol` components become protocol assets with their version, cipher suites and, from CycloneDX 1.7,
  TLS groups as the key exchange;
* `algorithm` components become algorithm assets only when nothing else in the CBOM uses them: algorithms a
  code scanner found, with their call sites. The algorithms that make up a certificate, a key or a cipher
  suite are already graded through that asset;
* `library` components become library assets when they are cryptography libraries.

Each asset records the CBOM file, its serial number, the tool that wrote it and the component's bom-ref in
`extra.cbom`, and where the tool found it (evidence occurrences) as its location. A CBOM keycensus wrote
itself reads back with its own properties (rotation, export, hardware, FIPS evidence, key exchange). The
CBOM's own vulnerabilities are not imported: keycensus's policy makes the findings.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import json
import logging
import re
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

from .. import registry
from ..model import (
    ALG_3DES,
    ALG_AES,
    ALG_CHACHA20,
    ALG_DES,
    ALG_DH,
    ALG_DSA,
    ALG_EC,
    ALG_ED448,
    ALG_ED25519,
    ALG_HMAC,
    ALG_MD5,
    ALG_ML_DSA,
    ALG_ML_KEM,
    ALG_RC4,
    ALG_RSA,
    ALG_SHA1,
    ALG_SLH_DSA,
    ALG_UNKNOWN,
    ALG_X448,
    ALG_X25519,
    KIND_ALGORITHM,
    KIND_CERTIFICATE,
    KIND_KEY,
    KIND_LIBRARY,
    KIND_PROTOCOL,
    STATE_ACTIVE,
    STATE_UNKNOWN,
    CryptoAsset,
)
from .base import GAP_UNAVAILABLE, Collector, gap_kind
from .crypto_libs import TLS_LIBRARIES, end_of_support, pq_support
from .x509util import _CURVE_NAMES

log = logging.getLogger(__name__)

SUPPORTED = ("1.6", "1.7")
KEY_TYPES = {"private-key", "public-key", "secret-key", "key"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

# Algorithm families and names, as CBOM producers write them, to keycensus's names. Order matters: the
# post-quantum and Edwards names first, so "ML-DSA" is not read as DSA or "Ed25519" as EC.
_ALGORITHMS: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), a) for p, a in (
    (r"ML-KEM|KYBER", ALG_ML_KEM), (r"ML-DSA|DILITHIUM", ALG_ML_DSA), (r"SLH-DSA|SPHINCS", ALG_SLH_DSA),
    (r"ED25519", ALG_ED25519), (r"ED448", ALG_ED448), (r"X25519", ALG_X25519), (r"X448", ALG_X448),
    (r"RSA", ALG_RSA), (r"\bECDSA|\bECDHE?\b|\bECMQV|\bECC\b|^EC\b|\bEC-", ALG_EC),
    (r"(?<![-\w])DSA\b", ALG_DSA), (r"\bFFDHE?\b|\bDHE?\b|DIFFIE", ALG_DH),
    (r"3DES|TDEA|DESEDE|TRIPLE-?DES", ALG_3DES), (r"(?<![-\w])DES\b", ALG_DES), (r"\bA?RC4\b|ARCFOUR", ALG_RC4),
    (r"\bAES", ALG_AES), (r"CHACHA20", ALG_CHACHA20), (r"\bHMAC", ALG_HMAC), (r"\bMD5\b", ALG_MD5),
    (r"\bSHA-?1\b(?!\d)", ALG_SHA1),
)]  # fmt: skip
_KEY_OIDS = {"1.2.840.113549.1.1.1": ALG_RSA, "1.2.840.10045.2.1": ALG_EC, "1.3.101.112": ALG_ED25519,
             "1.3.101.113": ALG_ED448, "1.3.101.110": ALG_X25519, "1.3.101.111": ALG_X448,
             "1.2.840.10040.4.1": ALG_DSA, "1.2.840.113549.1.3.1": ALG_DH}  # fmt: skip
_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ed25519", "1.3.101.113": "ed448", "1.2.840.10040.4.3": "dsa-with-sha1",
}  # fmt: skip
_HASH = re.compile(r"SHA-?(1|224|256|384|512)(?!\d)|\bMD5\b", re.I)
_SIZE = {ALG_RSA: re.compile(r"(?<!\d)(1024|1536|2048|3072|4096|7680|8192|15360)(?!\d)"),
         ALG_AES: re.compile(r"(?<!\d)(128|192|256)(?!\d)"), ALG_ML_KEM: re.compile(r"(?<!\d)(512|768|1024)(?!\d)"),
         ALG_ML_DSA: re.compile(r"(?<!\d)(44|65|87)(?!\d)"), ALG_DSA: re.compile(r"(?<!\d)(1024|2048|3072)(?!\d)"),
         ALG_DH: re.compile(r"(?<!\d)(1024|2048|3072|4096|6144|8192)(?!\d)")}  # fmt: skip
_CURVE_SIZE = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521}
_CDX_STATES = {"pre-activation", "active", "suspended", "deactivated", "compromised", "destroyed"}
_PROTOCOLS = {"tls": "TLS", "ssh": "SSH", "ipsec": "IPsec", "ike": "IKEv2", "sstp": "SSTP", "wpa": "WPA"}
# keycensus's own properties, read back from a CBOM keycensus wrote: name -> (asset field, type)
_OWN = {"rotationEnabled": ("rotation_enabled", bool), "exportable": ("exportable", bool),
        "hardwareBacked": ("hardware_backed", bool), "fipsValidated": ("fips_validated", bool),
        "selfSigned": ("self_signed", bool), "signatureHash": ("signature_hash", str),
        "keyExchange": ("key_exchange", str)}  # fmt: skip


def curve_name(curve: str | None) -> str | None:
    """P-256 for nist/P-256, secg/secp256r1, x962/prime256v1 or secp256r1; other curves as written."""
    if not curve:
        return None
    c = str(curve).split("/")[-1]
    c = {"prime256v1": "secp256r1", "prime192v1": "secp192r1"}.get(c, c)
    return _CURVE_NAMES.get(c, c)


def algorithm_of(comp: dict) -> dict[str, Any]:
    """keycensus's algorithm, size, curve and mode for an algorithm (or key) component."""
    cp = comp.get("cryptoProperties") or {}
    props = cp.get("algorithmProperties") or {}
    text = " ".join(str(x) for x in (props.get("algorithmFamily"), comp.get("name")) if x)
    alg = next((a for rx, a in _ALGORITHMS if rx.search(text)), None) or _KEY_OIDS.get(str(cp.get("oid") or ""))
    curve = curve_name(props.get("ellipticCurve") or props.get("curve"))
    if not curve:
        m = re.search(r"\bCurve:\s*([\w/-]+)", str(comp.get("description") or ""))
        curve = curve_name(m.group(1)) if m else None
    if alg == ALG_EC and curve in ("Ed25519", "Ed448", "curve25519", "x25519"):
        alg = {"Ed448": ALG_ED448, "Ed25519": ALG_ED25519}.get(curve, ALG_X25519)
    size = None
    param = str(props.get("parameterSetIdentifier") or "")
    if str(cp.get("oid") or "") in _SIGNATURE_OIDS and str(cp.get("oid")) not in _KEY_OIDS:
        param = ""  # a signature algorithm's parameter is its hash (SHA-512: 512), not the key size
    if param.isdigit():
        size = int(param)
    elif alg in _SIZE and (m := _SIZE[alg].search(f"{param} {comp.get('name')}")):
        size = int(m.group(1))
    if alg == ALG_EC and curve in _CURVE_SIZE:
        size = _CURVE_SIZE[curve]
    if props.get("primitive") == "combiner":
        alg = None  # a hybrid: its parts are not this algorithm, and keycensus does not guess which hybrid
    if not alg:
        name = str(comp.get("name") or "").strip()
        alg = name if name and name.lower() not in ("unknown", "other") else ALG_UNKNOWN
    mode = str(props.get("mode") or "").upper() or None
    if alg in (ALG_ED25519, ALG_ED448):
        curve = alg
    return {"algorithm": alg, "key_size": size, "curve": curve if alg in (ALG_EC, ALG_ED25519, ALG_ED448) else None,
            "mode": mode if mode not in (None, "UNKNOWN", "OTHER") else None}  # fmt: skip


@cache
def _registry_signatures() -> dict[str, str]:
    """CycloneDX registry names (ECDSA-SHA-256, RSA-PKCS1-1.5-SHA-256 …) to the names keycensus uses."""
    out = {}
    for name in _SIGNATURE_OIDS.values():
        norm = registry.signature_algorithm(name)
        if norm is not None and norm.resolved:
            out[norm.name.upper()] = name
    return out


def _signature(comp: dict) -> tuple[str, str | None]:
    """(signature algorithm, its hash as SHA256 / SHA1 / MD5) for a certificate's signature algorithm."""
    cp = comp.get("cryptoProperties") or {}
    raw = str(comp.get("name") or "")
    name = _SIGNATURE_OIDS.get(str(cp.get("oid") or "")) or _registry_signatures().get(raw.upper()) or raw
    m = _HASH.search(name) or _HASH.search(str(comp.get("name") or ""))
    h = None
    if m:
        h = "MD5" if m.group(0).upper() == "MD5" else f"SHA{m.group(1)}"
    return name, h


def _is_signature(comp: dict) -> bool:
    cp = comp.get("cryptoProperties") or {}
    if str(cp.get("oid") or "") in _SIGNATURE_OIDS and str(cp.get("oid")) not in _KEY_OIDS:
        return True
    name = str(comp.get("name") or "")
    return bool(_HASH.search(name)) and bool(re.search(r"RSA|ECDSA|DSA|WITH|PSS|PKCS1", name, re.I))


def _date(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _spki_sha256(value: Any) -> str | None:
    """SHA-256 of a public key carried as base64 DER or PEM: the SubjectPublicKeyInfo, as keycensus hashes it."""
    if not value:
        return None
    text = re.sub(r"-----[^-]+-----", "", str(value))
    try:
        der = base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        return None
    return hashlib.sha256(der).hexdigest() if der[:1] == b"\x30" else None


def _tool(meta: dict) -> str | None:
    """'name version' of the first tool in metadata.tools, in any of CycloneDX's three shapes."""
    tools = meta.get("tools")
    items: list = []
    if isinstance(tools, list):
        items = tools
    elif isinstance(tools, dict):
        items = (tools.get("components") or []) + (tools.get("services") or [])
    for t in items:
        if isinstance(t, dict) and t.get("name"):
            return " ".join(str(x) for x in (t.get("name"), t.get("version")) if x)
    return None


def _crypto_libraries() -> set[str]:
    from .dependencies import catalogue  # noqa: PLC0415

    names = {n.lower() for eco in catalogue().values() for n in eco}
    return names | {"openssl", "libressl", "boringssl", "gnutls", "nss", "wolfssl", "mbedtls", "libsodium",
                    "bouncycastle", "bcprov", "bcprov-jdk18on", "botan", "libgcrypt", "nettle"}  # fmt: skip


def _refs(obj: Any) -> set[str]:
    """Every bom-ref an object points at (algorithmRef, *Ref, relatedCryptographicAssets, cipher suites)."""
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.endswith("Ref") and isinstance(v, str):
                out.add(v)
            elif k == "relatedCryptographicAssets" and isinstance(v, list):
                out |= {r["ref"] for r in v if isinstance(r, dict) and r.get("ref")}
            elif k == "algorithms" and isinstance(v, list):
                out |= {r for r in v if isinstance(r, str)}
            else:
                out |= _refs(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= _refs(v)
    return out


def occurrences(fields: dict) -> list[str]:
    return fields["extra"]["cbom"].get("occurrences") or []


class CbomCollector(Collector):
    type_name = "cbom"

    def collect(self) -> list[CryptoAsset]:
        paths = [Path(str(p)).expanduser() for p in self.opt.get("paths") or []]
        if not paths:
            raise ValueError("cbom source needs 'paths': CBOM files, or folders that hold them")
        files: list[Path] = []
        missing: list[Path] = []
        depth = int(self.opt.get("depth", 4))
        for p in paths:
            if p.is_file():
                files.append(p)
            elif p.is_dir():
                files += self._find(p, depth)
            else:
                missing.append(p)
        self.coverage.expect("files", len(files) + len(missing))
        for p in missing:
            self.coverage.gap("files", str(p), "no such path", GAP_UNAVAILABLE)
        self._libraries = _crypto_libraries()
        assets: list[CryptoAsset] = []
        for f in files:
            try:
                bom = self._load(f)
                assets += self._read(bom, f)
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
                elif e.name.endswith((".json", ".json.gz")) and CbomCollector._looks_like_cbom(e):
                    out.append(e)

        walk(root, depth)
        return out

    @staticmethod
    def _looks_like_cbom(p: Path) -> bool:
        try:
            opener = gzip.open if p.name.endswith(".gz") else open
            with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
                head = fh.read(4096)
        except OSError:
            return False
        return '"bomFormat"' in head and "CycloneDX" in head

    @staticmethod
    def _load(p: Path) -> dict:
        opener = gzip.open if p.name.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as fh:
            bom = json.load(fh)
        if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
            raise ValueError("not a CycloneDX JSON document")
        if str(bom.get("specVersion")) not in SUPPORTED:
            raise ValueError(f"CycloneDX {bom.get('specVersion')}: CBOMs need 1.6 or 1.7")
        return bom

    # ------------------------------------------------------------ one CBOM
    def _read(self, bom: dict, path: Path) -> list[CryptoAsset]:
        comps: list[dict] = []

        def flatten(items: list) -> None:
            for c in items or []:
                if isinstance(c, dict):
                    comps.append(c)
                    flatten(c.get("components") or [])

        flatten(bom.get("components") or [])
        by_ref = {c["bom-ref"]: c for c in comps if c.get("bom-ref")}
        meta = bom.get("metadata") or {}
        origin = {"file": str(path), "serial": bom.get("serialNumber"), "tool": _tool(meta),
                  "spec": str(bom.get("specVersion")), "generated": meta.get("timestamp")}  # fmt: skip
        origin = {k: v for k, v in origin.items() if v}
        used: set[str] = set()  # algorithms and public keys another component uses
        for c in comps:
            cp = c.get("cryptoProperties") or {}
            if cp.get("assetType") in ("certificate", "related-crypto-material", "protocol"):
                used |= _refs(cp)
        depends = {d["ref"]: set(d.get("dependsOn") or []) for d in bom.get("dependencies") or []
                   if isinstance(d, dict) and d.get("ref")}  # fmt: skip
        for ref, on in depends.items():
            if (by_ref.get(ref, {}).get("cryptoProperties") or {}).get("assetType") in (
                "certificate",
                "protocol",
                "related-crypto-material",
            ):
                used |= on
        todo = list(used)  # and what those use in turn: a signature algorithm's hash, a suite's parts
        while todo:
            ref = todo.pop()
            more = (_refs(by_ref.get(ref, {}).get("cryptoProperties") or {}) | depends.get(ref, set())) - used
            used |= more
            todo += more
        out: list[CryptoAsset] = []
        self.skipped: dict[str, int] = {}
        for c in comps:
            cp = c.get("cryptoProperties") or {}
            kind = cp.get("assetType") or c.get("type")
            asset = None
            if kind == "certificate":
                asset = self._certificate(c, by_ref, origin)
            elif kind == "related-crypto-material":
                rcm = cp.get("relatedCryptoMaterialProperties") or {}
                if rcm.get("type") == "public-key" and c.get("bom-ref") in used:
                    continue  # a certificate's subject key: part of that certificate
                if rcm.get("type") not in KEY_TYPES:
                    self._skip(f"related-crypto-material of type {rcm.get('type') or 'unknown'}")
                    continue
                asset = self._key(c, by_ref, origin)
            elif kind == "protocol":
                asset = self._protocol(c, by_ref, origin)
            elif kind == "algorithm":
                if c.get("bom-ref") in used:
                    continue
                asset = self._algorithm(c, origin)
            elif c.get("type") in ("library", "framework"):
                asset = self._library(c, origin)
                if asset is None:
                    self._skip("libraries that are not cryptography libraries")
                    continue
            else:
                continue
            if asset is not None:
                out.append(asset)
        if self.skipped:
            log.info("[%s] %s: left out %s", self.name, path,
                     ", ".join(f"{n} {k}" for k, n in sorted(self.skipped.items())))  # fmt: skip
        return out

    def _skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    # ------------------------------------------------------------ helpers shared by every component
    def _common(self, c: dict, origin: dict) -> dict[str, Any]:
        occ = ((c.get("evidence") or {}).get("occurrences") or [])[:20]
        locs = [f"{o['location']}:{o['line']}" if o.get("line") else str(o["location"])
                for o in occ if isinstance(o, dict) and o.get("location")]  # fmt: skip
        extra: dict[str, Any] = {"cbom": {**origin, "bom_ref": c.get("bom-ref")}}
        if locs:
            extra["cbom"]["occurrences"] = locs
        own = {p.get("name", "")[10:]: p.get("value") for p in c.get("properties") or []
               if isinstance(p, dict) and str(p.get("name", "")).startswith("keycensus:")}  # fmt: skip
        fields: dict[str, Any] = {}
        for name, (field, typ) in _OWN.items():
            if own.get(name) is not None:
                fields[field] = own[name] == "true" if typ is bool else own[name]
        if own.get("source"):
            extra["cbom"]["keycensus_source"] = own["source"]
        tags = {p["name"][4:]: str(p.get("value")) for p in c.get("properties") or []
                if isinstance(p, dict) and str(p.get("name", "")).startswith("tag:")}  # fmt: skip
        if own.get("source"):  # keycensus's own CBOM: a merged record's places read "<source>: <location>"
            for s in str(own["source"]), *str(c.get("group") or "").split(","):
                locs = [x.removeprefix(f"{s}: ") for x in locs]
            if not locs and c.get("description") and c.get("type") == "cryptographic-asset":
                locs = [str(c["description"])]  # a certificate or key seen once: its location is the description
        serial = origin.get("serial") or origin.get("file")
        return {
            "native_id": f"{serial}#{c.get('bom-ref') or c.get('name')}",
            "location": (locs[0] + (f" (+{len(locs) - 1} more)" if len(locs) > 1 else "")) if locs
            else f"{Path(origin['file']).name} (CBOM)",
            "extra": extra,
            "tags": tags,
            **fields,
        }  # fmt: skip

    def _key_algorithm(self, c: dict, by_ref: dict) -> dict[str, Any]:
        """Algorithm, size and curve of a key, from the algorithm it links to or from its own name."""
        cp = c.get("cryptoProperties") or {}
        rcm = cp.get("relatedCryptoMaterialProperties") or {}
        refs = [rcm.get("algorithmRef")] + [
            r.get("ref")
            for r in rcm.get("relatedCryptographicAssets") or []
            if isinstance(r, dict) and r.get("type") in (None, "algorithm")
        ]
        linked = [by_ref[r] for r in refs if r in by_ref]  # not securedBy: that is the key protecting this one
        alg = algorithm_of(linked[0]) if linked else {"algorithm": ALG_UNKNOWN, "key_size": None, "curve": None}
        if alg["algorithm"] == ALG_UNKNOWN:
            alg = algorithm_of(c)
        if rcm.get("size"):
            alg["key_size"] = int(rcm["size"])
        return alg

    # ------------------------------------------------------------ component kinds
    def _certificate(self, c: dict, by_ref: dict, origin: dict) -> CryptoAsset:
        cp = (c.get("cryptoProperties") or {}).get("certificateProperties") or {}
        sig = pk = pk_alg = None
        for r in cp.get("relatedCryptographicAssets") or []:
            target = by_ref.get(r.get("ref"))
            if not target:
                continue
            t = str(r.get("type") or "")
            tcp = target.get("cryptoProperties") or {}
            if tcp.get("assetType") == "related-crypto-material":
                pk = target
            elif "signature" in t.lower() or (t == "algorithm" and _is_signature(target)):
                sig = target
            else:
                pk_alg = target
        sig = sig or by_ref.get(cp.get("signatureAlgorithmRef"))
        spk = by_ref.get(cp.get("subjectPublicKeyRef"))
        if spk is not None:
            if (spk.get("cryptoProperties") or {}).get("assetType") == "related-crypto-material":
                pk = spk
            else:
                pk_alg = spk
        alg = {"algorithm": ALG_UNKNOWN, "key_size": None, "curve": None}
        spki = None
        if pk is not None:
            alg = self._key_algorithm(pk, by_ref)
            spki = _spki_sha256((pk["cryptoProperties"].get("relatedCryptoMaterialProperties") or {}).get("value"))
        elif pk_alg is not None:
            alg = algorithm_of(pk_alg)
        sig_name, sig_hash = _signature(sig) if sig else (None, None)
        fields = self._common(c, origin)
        fp = cp.get("fingerprint") or {}
        if str(fp.get("alg", "")).upper().replace("-", "") == "SHA256" and fp.get("content"):
            fields["fingerprint_sha256"] = str(fp["content"]).replace(":", "").lower()
        subject, issuer = cp.get("subjectName") or c.get("name"), cp.get("issuerName") or None
        fields.setdefault("self_signed", bool(issuer) and subject == issuer)
        fields.setdefault("signature_hash", sig_hash)
        return self.asset(
            kind=KIND_CERTIFICATE, name=str(c.get("name") or subject), subject=subject, issuer=issuer,
            algorithm=alg["algorithm"], key_size=alg["key_size"], curve=alg["curve"], key_type="public-key",
            created=_date(cp.get("notValidBefore")), expires=_date(cp.get("notValidAfter")),
            signature_algorithm=sig_name, public_key_sha256=spki, state=STATE_ACTIVE, **fields,
        )  # fmt: skip

    def _key(self, c: dict, by_ref: dict, origin: dict) -> CryptoAsset:
        cp = c.get("cryptoProperties") or {}
        rcm = cp.get("relatedCryptoMaterialProperties") or {}
        alg = self._key_algorithm(c, by_ref)
        fields = self._common(c, origin)
        secured = str((rcm.get("securedBy") or {}).get("mechanism") or "").lower()
        if secured and "hardware_backed" not in fields:
            fields["hardware_backed"] = secured in ("hsm", "tpm", "sgx", "tee", "smartcard", "hardware")
        if rcm.get("type") == "public-key":
            fields["public_key_sha256"] = _spki_sha256(rcm.get("value"))
        name = str(c.get("name") or "")
        return self.asset(
            kind=KIND_KEY, name=name or f"{alg['algorithm']} key", key_type=rcm.get("type") or "key",
            algorithm=alg["algorithm"], key_size=alg["key_size"], curve=alg["curve"],
            created=_date(rcm.get("creationDate")), last_rotated=_date(rcm.get("updateDate")),
            expires=_date(rcm.get("expirationDate")),
            state=rcm.get("state") if rcm.get("state") in _CDX_STATES else STATE_UNKNOWN, **fields,
        )  # fmt: skip

    def _protocol(self, c: dict, by_ref: dict, origin: dict) -> CryptoAsset:
        pp = (c.get("cryptoProperties") or {}).get("protocolProperties") or {}
        own = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
        proto = own.get("keycensus:protocol") or _PROTOCOLS.get(str(pp.get("type") or "").lower(), "other")
        suites, groups = [], []
        for s in pp.get("cipherSuites") or []:
            if isinstance(s, dict):
                if s.get("name"):
                    suites.append(str(s["name"]))
                groups += [str(g) for g in s.get("tlsGroups") or []]
        fields = self._common(c, origin)
        if groups and "key_exchange" not in fields:
            fields["key_exchange"] = groups[0]
            fields["extra"]["key_exchange"] = {"probe": "imported", "groups": sorted(set(groups))}
        weak = [p["value"] for p in c.get("properties") or []
                if isinstance(p, dict) and p.get("name") == "keycensus:weakVersionsAccepted"]  # fmt: skip
        version = str(pp.get("version") or "") or None
        if version and proto == "TLS" and re.fullmatch(r"1\.[0-3]", version):
            version = f"TLSv{version}"
        name = str(c.get("name") or proto)
        if ":" not in name and occurrences(fields):  # a protocol read from a file, not an endpoint
            name = f"{name} ({fields['location']})"
        return self.asset(kind=KIND_PROTOCOL, name=name, protocol=proto, protocol_version=version,
                          cipher_suites=suites, weak_versions_accepted=weak, state=STATE_ACTIVE, **fields)  # fmt: skip

    def _algorithm(self, c: dict, origin: dict) -> CryptoAsset:
        alg = algorithm_of(c)
        fields = self._common(c, origin)
        if alg["mode"]:
            fields["extra"]["mode"] = alg["mode"]
        fields["extra"]["occurrence_count"] = len(fields["extra"]["cbom"].get("occurrences") or [])
        return self.asset(kind=KIND_ALGORITHM, name=str(c.get("name") or alg["algorithm"]),
                          algorithm=alg["algorithm"], key_size=alg["key_size"], curve=alg["curve"],
                          state=STATE_ACTIVE, **fields)  # fmt: skip

    def _library(self, c: dict, origin: dict) -> CryptoAsset | None:
        name = str(c.get("name") or "")
        purl = str(c.get("purl") or "")
        base = name.lower()
        if purl:
            base = purl.split("/")[-1].split("@")[0].lower()
        tls_library = name in TLS_LIBRARIES  # as the crypto-libs source names them, "Go crypto/tls" included
        if not tls_library and base not in self._libraries and name.lower() not in self._libraries:
            return None
        fields = self._common(c, origin)
        if tls_library:
            version = str(c["version"]) if c.get("version") else None
            support, why = pq_support(name, version)
            image, sep, file = fields["location"].partition(":/")
            fields["extra"].update({"pq_hybrid": support, "pq_hybrid_why": why, "end_of_support":
                                    end_of_support(name, version), "file": "/" + file if sep else fields["location"],
                                    "image": image if sep and len(image) > 1 else None})  # fmt: skip
        fields["extra"].update({"library": name, "version": c.get("version"), "purl": purl or None})
        fields["extra"] = {k: v for k, v in fields["extra"].items() if v is not None}
        return self.asset(kind=KIND_LIBRARY, name=f"{name} {c.get('version') or ''}".strip(), algorithm=name,
                          state=STATE_ACTIVE, **fields)  # fmt: skip
