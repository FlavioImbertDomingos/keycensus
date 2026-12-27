"""The two things keycensus produces: **assets** (what you have) and
**findings** (what's wrong with it).

Every collector, whatever it talks to (an HSM over PKCS#11, Vault over HTTP,
AWS KMS over boto3, a folder of PEM files, a TLS port), normalises what it sees
into `CryptoAsset` objects. Everything downstream -- policy rules, the CBOM,
the HTML report, Prometheus metrics -- only ever sees this model. That is what
makes the collectors pluggable.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

# ---------------------------------------------------------------- vocab
KIND_KEY = "key"
KIND_CERTIFICATE = "certificate"
KIND_PROTOCOL = "protocol"
KIND_ALGORITHM = "algorithm"  # an algorithm the code calls (code collector), with its call sites
KIND_LIBRARY = "library"  # a crypto library a binary or image carries (crypto-libs collector), with its version

# Canonical algorithm names. Collectors map vendor spellings onto these.
ALG_RSA = "RSA"
ALG_EC = "EC"  # ECDSA / ECDH on Weierstrass curves (P-256 ...)
ALG_ED25519 = "Ed25519"
ALG_ED448 = "Ed448"
ALG_X25519 = "X25519"
ALG_X448 = "X448"
ALG_DSA = "DSA"
ALG_DH = "DH"
ALG_AES = "AES"
ALG_3DES = "3DES"
ALG_DES = "DES"
ALG_RC4 = "RC4"
ALG_CHACHA20 = "ChaCha20"
ALG_HMAC = "HMAC"
ALG_MD5 = "MD5"
ALG_SHA1 = "SHA-1"
ALG_ML_KEM = "ML-KEM"
ALG_ML_DSA = "ML-DSA"
ALG_SLH_DSA = "SLH-DSA"
ALG_UNKNOWN = "unknown"

# Signature algorithms with no key-agreement or encryption mode. A "derive" purpose on one of these
# (Vault transit reports supports_derivation for Ed25519, meaning per-context derived signing keys)
# never makes it a key-establishment key.
SIGNATURE_ONLY_ALGORITHMS = frozenset({ALG_ED25519, ALG_ED448, ALG_DSA, ALG_ML_DSA, ALG_SLH_DSA})

STATE_ACTIVE = "active"
STATE_PRE_ACTIVATION = "pre-activation"
STATE_SUSPENDED = "suspended"
STATE_DEACTIVATED = "deactivated"
STATE_COMPROMISED = "compromised"
STATE_DESTROYED = "destroyed"
STATE_UNKNOWN = "unknown"

SEVERITIES = ("critical", "high", "medium", "low", "info")


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z") if dt else None


@dataclass
class CryptoAsset:
    """One key, certificate, or protocol endpoint, described the same way
    regardless of where it came from."""

    source: str  # name of the configured source, e.g. "prod-hsm"
    source_type: str  # collector type, e.g. "pkcs11"
    kind: str  # key | certificate | protocol | algorithm | library
    name: str  # human label (key label, cert CN, host:port)
    native_id: str  # id in the source system (CKA_ID, ARN, path ...)
    algorithm: str = ALG_UNKNOWN
    key_size: int | None = None  # bits (RSA modulus, AES key, EC field size)
    curve: str | None = None  # P-256, secp384r1, ...
    key_type: str = "key"  # secret-key | private-key | public-key | key
    purposes: list[str] = field(default_factory=list)  # encrypt decrypt sign verify wrap ...
    created: datetime | None = None
    last_rotated: datetime | None = None
    expires: datetime | None = None
    state: str = STATE_UNKNOWN
    rotation_enabled: bool | None = None  # automatic rotation configured?
    exportable: bool | None = None
    hardware_backed: bool | None = None
    # "the key lives in a module documented as FIPS validated". Which standard, which level and which
    # certificate is in fips_evidence; nothing asserts a level without a certificate (see fips_level()).
    fips_validated: bool | None = None
    fips_evidence: dict[str, Any] | None = None
    location: str = ""  # where it lives, for humans (slot/token, mount path, region)
    # certificate-only
    subject: str | None = None
    issuer: str | None = None
    signature_algorithm: str | None = None  # e.g. sha256WithRSAEncryption
    signature_hash: str | None = None  # SHA256 / SHA1 / MD5
    self_signed: bool | None = None
    fingerprint_sha256: str | None = None
    # SHA-256 of the DER SubjectPublicKeyInfo, for certificates and for keys whose public half the collector
    # can see. The same value on a certificate and a key means the certificate is for that key; the same
    # value on two keys means one key pair seen in two places (keycensus.identity).
    public_key_sha256: str | None = None
    # protocol-only
    protocol: str | None = None  # TLS
    protocol_version: str | None = None  # TLSv1.2
    cipher_suites: list[str] = field(default_factory=list)
    weak_versions_accepted: list[str] = field(default_factory=list)
    # key exchange the endpoint uses: TLS 1.3 group (x25519, X25519MLKEM768 ...) or SSH kex algorithm.
    # Classified by analysis.strength.key_exchange_class; details in extra["key_exchange"].
    key_exchange: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)
    # who uses it -- inferred by the collector (IAM principals, grants, Vault policies, NTLS clients,
    # CipherTrust application/owner ...). Each entry: {"type": principal|policy|application|client|user,
    # "id": "...", "via": "iam-policy|grant|vault-policy|owner|..."}
    used_by: list[dict[str, str]] = field(default_factory=list)
    # applications linked to this asset (names), filled by keycensus.linking
    applications: list[str] = field(default_factory=list)
    # who actually called the key, from the key store's audit log (keycensus.usage). None: no log covers the
    # key. Otherwise the log window, one entry per principal (operations, counts, refused calls, first and last
    # call, whether used_by authorises it) and authorized_not_seen, the authorised consumers that did not call.
    observed_use: dict[str, Any] | None = None
    # Was the asset seen in this scan? False when it was carried forward from the previous scan because its
    # source failed or the part of the source that holds it could not be scanned: it still exists as far as
    # anyone knows, but nobody has looked. last_observed is when it was last actually seen.
    observed: bool = True
    last_observed: datetime | None = None

    # ------------------------------------------------------------ identity
    @property
    def id(self) -> str:
        """Stable, unique, URL-safe id: kc-<12 hex> derived from source + native id."""
        digest = hashlib.sha256(f"{self.source}|{self.kind}|{self.native_id}".encode()).hexdigest()
        return f"kc-{digest[:12]}"

    @property
    def age_days(self) -> float | None:
        if self.created is None:
            return None
        return (utcnow() - self.created).total_seconds() / 86400

    @property
    def days_since_rotation(self) -> float | None:
        anchor = self.last_rotated or self.created
        if anchor is None:
            return None
        return (utcnow() - anchor).total_seconds() / 86400

    @property
    def days_until_expiry(self) -> float | None:
        if self.expires is None:
            return None
        return (self.expires - utcnow()).total_seconds() / 86400

    @property
    def display_algorithm(self) -> str:
        composite = (self.extra or {}).get("composite")
        if composite:
            return f"{self.algorithm}-{self.key_size}+{composite}" if self.key_size else f"{self.algorithm}+{composite}"
        if self.curve and self.curve != self.algorithm:
            return f"{self.algorithm}-{self.curve}"
        if self.key_size:
            return f"{self.algorithm}-{self.key_size}"
        return self.algorithm

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["id"] = self.id
        for k in ("created", "last_rotated", "expires", "last_observed"):
            d[k] = iso(getattr(self, k))
        d["age_days"] = round(self.age_days, 1) if self.age_days is not None else None
        d["days_until_expiry"] = round(self.days_until_expiry, 1) if self.days_until_expiry is not None else None
        d["display_algorithm"] = self.display_algorithm
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CryptoAsset:
        """Inverse of to_dict() (for re-linking / re-reporting a saved inventory.json)."""
        names = {f.name for f in cls.__dataclass_fields__.values()}
        kw = {k: v for k, v in d.items() if k in names}
        for k in ("created", "last_rotated", "expires", "last_observed"):
            v = kw.get(k)
            if isinstance(v, str):
                kw[k] = datetime.fromisoformat(v.replace("Z", "+00:00"))
            elif v is not None and not isinstance(v, datetime):
                kw[k] = None
        return cls(**kw)


@dataclass
class Finding:
    """Something a policy rule didn't like about an asset."""

    rule_id: str
    severity: str  # critical | high | medium | low | info
    title: str
    detail: str
    remediation: str
    asset_id: str
    asset_name: str
    source: str
    controls: list[str] = field(default_factory=list)  # e.g. ["PCI-DSS-4.0:3.7.4"]
    references: list[str] = field(default_factory=list)
    # False when the asset was not observed in this scan (carried forward): the finding is still open, but
    # could not be re-verified. It is never resolved by a scan that did not look.
    verified: bool = True
    # The policy pack that produced the finding, as name@version: a ticket or an audit can say which policy
    # opened it, and a diff can tell a policy change from a change in the estate.
    policy: str | None = None
    # Whose fix it is: you, public-ca, os-vendor or product-vendor (analysis/fix_owner.py), and why.
    fix_owner: str = "you"
    fix_owner_why: str | None = None
    # From the records people keep in the UI (keycensus.records): open, overdue or accepted; the due date; and
    # the risk exception that accepts it. Left out of the output when no records are kept.
    status: str | None = None
    due: str | None = None
    exception: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("status", "due", "exception"):
            if d[k] is None:
                del d[k]
        return d


@dataclass
class Application:
    """An application (usually described by an SBOM) and the cryptographic assets it uses."""

    name: str
    version: str | None = None
    bom_ref: str | None = None  # bom-ref of the application component (from its SBOM, or generated)
    purl: str | None = None
    owner: str | None = None
    description: str | None = None
    sbom_path: str | None = None
    sbom_serial: str | None = None  # serialNumber (CycloneDX) or documentNamespace (SPDX)
    sbom_components: int | None = None
    sbom_format: str | None = None  # "cyclonedx" | "spdx"
    uses: list[dict[str, Any]] = field(default_factory=list)  # selectors from the config
    asset_ids: list[str] = field(default_factory=list)
    matches: dict[str, list[str]] = field(default_factory=dict)  # asset id -> why it matched
    pci_scope: bool | None = None  # True: its keys carry PAN (PCI DSS 4.2.1.1, 12.3.3); False: reviewed, no PAN
    # For the post-quantum migration order (analysis/migration.py): classification, confidential_years,
    # exposure, replacement, migration_years. Declared in config or from the CMDB; empty means assumed.
    risk: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> str:
        return self.bom_ref or f"app:{self.name}" + (f"@{self.version}" if self.version else "")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ref"] = self.ref
        d["assets"] = len(self.asset_ids)
        return d


SCAN_COMPLETE, SCAN_PARTIAL, SCAN_FAILED = "complete", "partial", "failed"
GAP_DENIED, GAP_UNAVAILABLE, GAP_ERROR = "denied", "unavailable", "error"


@dataclass
class ScopeCoverage:
    """One kind of scope inside a source (accounts, regions, subscriptions, namespaces ...)."""

    expected: int | None = None  # None: the total could not be discovered, so no percentage is claimed
    scanned: int = 0
    gaps: list[dict[str, str]] = field(default_factory=list)  # {"id", "kind": denied|unavailable|error, "reason"}

    def to_dict(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for g in self.gaps:
            by_kind[g["kind"]] = by_kind.get(g["kind"], 0) + 1
        return {"expected": self.expected, "scanned": self.scanned, **by_kind, "gaps": self.gaps}


@dataclass
class Coverage:
    """What a source looked at, and what it could not. A source with any gap is `partial`."""

    scopes: dict[str, ScopeCoverage] = field(default_factory=dict)
    # optional permissions that were denied: the scan is complete, but some fields are missing
    optional_denied: dict[str, int] = field(default_factory=dict)  # "kms:ListGrants" -> how many times
    # lines the source was told to skip (keycensus:ignore in code): file, line, reason, what was skipped
    ignored: list[dict[str, Any]] = field(default_factory=list)
    # call sites whose algorithm the code collector could not read (a variable it could not follow)
    unresolved: list[dict[str, Any]] = field(default_factory=list)

    def scope(self, name: str) -> ScopeCoverage:
        return self.scopes.setdefault(name, ScopeCoverage())

    def expect(self, scope: str, n: int | None) -> None:
        self.scope(scope).expected = n

    def ok(self, scope: str, n: int = 1) -> None:
        self.scope(scope).scanned += n

    def gap(self, scope: str, item_id: str, reason: str, kind: str = GAP_ERROR) -> None:
        self.scope(scope).gaps.append({"id": f"{scope}:{item_id}", "kind": kind, "reason": str(reason)[:300]})

    def optional(self, permission: str) -> None:
        self.optional_denied[permission] = self.optional_denied.get(permission, 0) + 1

    @property
    def gap_ids(self) -> set[str]:
        return {g["id"] for s in self.scopes.values() for g in s.gaps}

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "scopes": {k: v.to_dict() for k, v in self.scopes.items()},
            "optional_denied": self.optional_denied,
        }
        if self.ignored:
            d["ignored"] = self.ignored
        if self.unresolved:
            d["unresolved"] = self.unresolved
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> Coverage:
        c = cls()
        for name, s in ((d or {}).get("scopes") or {}).items():
            c.scopes[name] = ScopeCoverage(s.get("expected"), int(s.get("scanned") or 0), list(s.get("gaps") or []))
        c.optional_denied = dict((d or {}).get("optional_denied") or {})
        c.ignored = list((d or {}).get("ignored") or [])
        c.unresolved = list((d or {}).get("unresolved") or [])
        return c

    def describe(self) -> str:
        """'42 accounts expected, 39 scanned, 2 denied, 1 unavailable; regions: 17 scanned'"""
        parts = []
        for name, s in self.scopes.items():
            kinds = s.to_dict()
            bits = [f"{s.expected} expected" if s.expected is not None else "total unknown", f"{s.scanned} scanned"]
            bits += [f"{kinds[k]} {k}" for k in (GAP_DENIED, GAP_UNAVAILABLE, GAP_ERROR) if kinds.get(k)]
            parts.append(f"{name}: {', '.join(bits)}")
        return "; ".join(parts)


FIPS_STANDARDS = {"FIPS 140-2": "2", "FIPS 140-3": "3"}
FIPS_FIELDS = ("standard", "level", "certificate", "module", "version", "operational_environment", "status",
               "validated_on", "sunset", "url")  # fmt: skip


def normalise_fips_evidence(raw: dict[str, Any], owner: str = "fips_evidence") -> dict[str, Any]:
    """Check a configured FIPS evidence block. Standard, level and certificate together make it
    certificate-backed; anything less is recorded but never turned into a level."""
    ev = {k: raw[k] for k in FIPS_FIELDS if raw.get(k) not in (None, "")}
    unknown = set(raw) - set(FIPS_FIELDS)
    if unknown:
        raise ValueError(f"{owner}: unknown field(s) {sorted(unknown)}; expected {', '.join(FIPS_FIELDS)}")
    if "standard" in ev:
        std = str(ev["standard"]).upper().replace("FIPS140", "FIPS 140").replace("FIPS-140", "FIPS 140")
        if std not in FIPS_STANDARDS:
            raise ValueError(f"{owner}: standard must be FIPS 140-2 or FIPS 140-3, not {ev['standard']!r}")
        ev["standard"] = std
    if "level" in ev:
        if str(ev["level"]) not in ("1", "2", "3", "4"):
            raise ValueError(f"{owner}: level must be 1 to 4, not {ev['level']!r}")
        ev["level"] = int(ev["level"])
    if "certificate" in ev:
        cert = str(ev["certificate"]).lstrip("#")
        if not cert.isdigit():
            raise ValueError(f"{owner}: certificate is the CMVP certificate number, e.g. 4884")
        ev["certificate"] = cert
        ev.setdefault(
            "url", f"https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/{cert}"
        )
    ev["basis"] = "cmvp-certificate" if {"standard", "level", "certificate"} <= set(ev) else "configured"
    return ev


def fips_level(evidence: dict[str, Any] | None) -> str | None:
    """CycloneDX certificationLevel (fips140-3-l3) or None. Only from certificate-backed evidence."""
    if not evidence or evidence.get("basis") != "cmvp-certificate":
        return None
    return f"fips140-{FIPS_STANDARDS[evidence['standard']]}-l{evidence['level']}"


def asset_in_gap(asset: dict[str, Any] | CryptoAsset, gap_ids: set[str]) -> bool:
    """Could this asset have been in a part of its source that was not scanned? Assets say which scopes
    they belong to in extra.coverage_scope (["account:111", "region:111/us-east-1"]). An asset that does
    not say is assumed to be in the gap: unknown is never treated as checked."""
    extra = asset.get("extra") if isinstance(asset, dict) else asset.extra
    scopes = (extra or {}).get("coverage_scope")
    if not scopes:
        return True
    return bool(set(scopes) & gap_ids)


@dataclass
class SourceResult:
    """What one collector produced, plus whether it worked and how much of the source it reached."""

    name: str
    type: str
    assets: list[CryptoAsset] = field(default_factory=list)
    error: str | None = None
    duration_seconds: float = 0.0
    coverage: Coverage = field(default_factory=Coverage)
    carried: int = 0  # assets carried forward from the previous scan, not observed now

    def to_dict(self) -> dict[str, Any]:
        """The whole result, assets included: what an agent sends its server."""
        return {"name": self.name, "type": self.type, "error": self.error,
                "duration_seconds": round(self.duration_seconds, 3), "coverage": self.coverage.to_dict(),
                "carried": self.carried, "assets": [a.to_dict() for a in self.assets]}  # fmt: skip

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SourceResult:
        if not isinstance(d.get("name"), str) or not isinstance(d.get("type"), str):
            raise ValueError("a source result needs a name and a type")
        assets = [CryptoAsset.from_dict(a) for a in d.get("assets") or []]
        if any(a.source != d["name"] for a in assets):
            raise ValueError(f"an asset in {d['name']} names another source")
        return cls(name=d["name"], type=d["type"], assets=assets, error=d.get("error"),
                   duration_seconds=float(d.get("duration_seconds") or 0),
                   coverage=Coverage.from_dict(d.get("coverage")), carried=int(d.get("carried") or 0))  # fmt: skip

    @property
    def status(self) -> str:
        if self.error:
            return SCAN_FAILED
        return SCAN_PARTIAL if self.coverage.gap_ids else SCAN_COMPLETE

    def unverified(self, asset: dict[str, Any] | CryptoAsset) -> bool:
        """A previously seen asset that is missing now: is that because nobody could look?"""
        if self.status == SCAN_FAILED:
            return True
        return self.status == SCAN_PARTIAL and asset_in_gap(asset, self.coverage.gap_ids)

    def why_unverified(self, asset: dict[str, Any] | CryptoAsset) -> str:
        """The gap that hid this asset, e.g. 'paths:/mnt/keys: does not exist', or the source error."""
        if self.error:
            return f"source failed: {self.error}"
        extra = asset.get("extra") if isinstance(asset, dict) else asset.extra
        scopes = set((extra or {}).get("coverage_scope") or [])
        hits = [f"{g['id']}: {g['reason']}" for s in self.coverage.scopes.values() for g in s.gaps if g["id"] in scopes]
        return "; ".join(hits) or f"partial scan ({self.coverage.describe()})"


@dataclass
class Inventory:
    """A complete scan: all assets from all sources, plus findings."""

    generated_at: datetime
    sources: list[SourceResult]
    findings: list[Finding] = field(default_factory=list)
    policy_name: str = "default"
    applications: list[Application] = field(default_factory=list)
    policy_pack: dict[str, Any] | None = None  # Policy.describe(): version, digest, dates, upcoming changes
    usage: dict[str, Any] | None = None  # the audit logs read for observed use (keycensus.usage), if any
    cmdb: dict[str, Any] | None = None  # owners from a CMDB export: matched, ambiguous, unmatched (keycensus.cmdb)

    @property
    def assets(self) -> list[CryptoAsset]:
        return [a for s in self.sources for a in s.assets]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Inventory:
        """Rebuild an Inventory from inventory.json (assets, findings, sources, applications)."""
        by_source: dict[str, list[CryptoAsset]] = {}
        for a in d.get("assets") or []:
            by_source.setdefault(a["source"], []).append(CryptoAsset.from_dict(a))
        sources = [
            SourceResult(name=s["name"], type=s["type"], assets=by_source.get(s["name"], []), error=s.get("error"),
                         duration_seconds=float(s.get("duration_seconds") or 0),
                         coverage=Coverage.from_dict(s.get("coverage")), carried=int(s.get("carried") or 0))
            for s in d.get("sources") or []
        ]  # fmt: skip
        generated = d.get("generated_at")
        inv = cls(
            generated_at=datetime.fromisoformat(generated.replace("Z", "+00:00")) if generated else utcnow(),
            sources=sources,
            policy_name=str(d.get("policy", "default")),
            policy_pack=d.get("policy_pack"),
            usage=d.get("usage"),
            cmdb=d.get("cmdb"),
        )
        fnames = {f.name for f in Finding.__dataclass_fields__.values()}
        inv.findings = [Finding(**{k: v for k, v in f.items() if k in fnames}) for f in d.get("findings") or []]
        anames = {f.name for f in Application.__dataclass_fields__.values()}
        inv.applications = [
            Application(**{k: v for k, v in a.items() if k in anames}) for a in d.get("applications") or []
        ]
        return inv

    def summary(self) -> dict[str, Any]:
        by_sev = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            by_sev[f.severity] += 1
        by_kind: dict[str, int] = {}
        by_alg: dict[str, int] = {}
        for a in self.assets:
            by_kind[a.kind] = by_kind.get(a.kind, 0) + 1
            by_alg[a.display_algorithm] = by_alg.get(a.display_algorithm, 0) + 1
        linked = sum(1 for a in self.assets if a.applications)
        covered = [a for a in self.assets if a.observed_use is not None]
        from .identity import group, relationships  # noqa: PLC0415  (identity imports model)

        idents = group(self.assets)
        return {
            "assets": len(self.assets),
            # the same certificate or key pair seen in several places counts once here (keycensus.identity)
            "assets_distinct": len(idents),
            "assets_in_several_places": sum(1 for i in idents if i.places > 1),
            "relationships": len(relationships(self.assets, idents)),
            "sources": len(self.sources),
            "sources_failed": sum(1 for s in self.sources if s.error),
            "sources_partial": sum(1 for s in self.sources if s.status == SCAN_PARTIAL),
            "scan_status": self.status,
            "assets_unobserved": sum(1 for a in self.assets if not a.observed),
            "findings_unverified": sum(1 for f in self.findings if not f.verified),
            "applications": len(self.applications),
            "assets_linked": linked,
            "assets_unlinked": len(self.assets) - linked if self.applications else None,
            # observed use (keycensus.usage): None when no audit log was read
            "assets_usage_covered": len(covered) if self.usage else None,
            "assets_used": sum(1 for a in covered if a.observed_use.get("succeeded")) if self.usage else None,
            "assets_not_used": sum(1 for a in covered if not a.observed_use.get("succeeded")) if self.usage else None,
            "findings": len(self.findings),
            "findings_by_severity": by_sev,
            "assets_by_kind": by_kind,
            "assets_by_algorithm": dict(sorted(by_alg.items(), key=lambda kv: -kv[1])),
        }

    @property
    def status(self) -> str:
        """complete: every source fully scanned. partial: some source failed or missed part of its scope.
        failed: no source worked."""
        if self.sources and all(s.status == SCAN_FAILED for s in self.sources):
            return SCAN_FAILED
        return SCAN_COMPLETE if all(s.status == SCAN_COMPLETE for s in self.sources) else SCAN_PARTIAL

    def executive(self) -> dict[str, Any]:
        """Quantum exposure and what falls due before each PQC date, as of the scan (analysis.executive)."""
        from .analysis.executive import summarize  # noqa: PLC0415  (analysis imports model)

        return summarize(self, today=self.generated_at)

    def to_dict(self) -> dict[str, Any]:
        from .identity import group, index, relationships  # noqa: PLC0415

        idents = group(self.assets)
        idx = index(idents)
        out = {
            "tool": "keycensus",
            "generated_at": iso(self.generated_at),
            "policy": self.policy_name,
            "policy_pack": self.policy_pack,
            "summary": self.summary(),
            "executive": self.executive(),
            "sources": [
                {
                    "name": s.name,
                    "type": s.type,
                    "assets": len(s.assets),
                    "error": s.error,
                    "status": s.status,
                    "coverage": s.coverage.to_dict(),
                    "carried": s.carried,
                    "duration_seconds": round(s.duration_seconds, 3),
                }
                for s in self.sources
            ],
            "applications": [a.to_dict() for a in self.applications],
            "usage": self.usage,
            **({"cmdb": self.cmdb} if self.cmdb is not None else {}),
            "assets": [a.to_dict() | {"identity": idx[a.id]} for a in self.assets],
            # identities with more than one record; every asset above names its identity
            "identities": [i.to_dict() for i in idents if len(i.asset_ids) > 1],
            "relationships": relationships(self.assets, idents),
            "findings": [f.to_dict() for f in self.findings],
        }
        from .analysis.pci_scope import compute  # noqa: PLC0415

        scope = compute(out)
        if scope is not None:
            out["pci_scope"] = scope
        return out
