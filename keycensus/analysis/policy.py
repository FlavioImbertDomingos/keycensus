"""The rules. Each rule is a small function: asset in, zero or more findings out.

Thresholds and severities come from a policy YAML (see data/default-policy.yml)
so an organisation can tune them without touching code.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from ..model import (
    ALG_3DES,
    ALG_DES,
    ALG_DSA,
    ALG_RC4,
    ALG_UNKNOWN,
    KIND_ALGORITHM,
    KIND_CERTIFICATE,
    KIND_KEY,
    KIND_LIBRARY,
    KIND_PROTOCOL,
    SIGNATURE_ONLY_ALGORITHMS,
    STATE_ACTIVE,
    STATE_UNKNOWN,
    CryptoAsset,
    Finding,
)
from . import fix_owner, image_advice, strength, transitions

WEAK_ALGORITHMS = {ALG_DES, ALG_RC4, ALG_3DES} | strength.LEGACY_CIPHERS
WEAK_HASHES = {"MD2", "MD4", "MD5", "SHA1", "SHA-1"}
WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1", "DTLSv1.0"}
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "DES_CBC", "DES40", "NULL", "EXPORT", "anon", "MD5", "RC2", "IDEA")
# CA/Browser Forum ballot SC-081v3, by issue date. Used when a pack replaces `certificate:` without this key.
DEFAULT_MAX_VALIDITY = [
    {"days": 398},
    {"from": date(2026, 3, 15), "days": 200},
    {"from": date(2027, 3, 15), "days": 100},
    {"from": date(2029, 3, 15), "days": 47},
]
PROTECTIVE_PURPOSES = {"encrypt", "decrypt", "wrap", "unwrap", "sign"}


SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")
RULE_KEYS = {"enabled", "severity", "effective", "schedule", "applies_to", "controls", "references", "rationale",
             "curves_below_384"}  # fmt: skip
# Rules that can grade curves under 384 bits apart: NIST disallows them five years before RSA and P-384.
SMALL_CURVE_RULES = {"quantum-vulnerable", "quantum-vulnerable-encryption", "quantum-vulnerable-key-exchange"}
APPLIES_KEYS = {"kinds", "sources", "source_types", "exclude_sources", "exclude_source_types"}
PACK_KEYS = {"name", "version", "effective", "review_by", "owner", "description", "references", "extends",
             "applies_to", "rules", "cryptoperiod_days", "certificate"}  # fmt: skip


class PolicyError(ValueError):
    """A policy pack that cannot be used: every problem found, one per line."""


def _as_date(v: Any) -> date | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


def builtin_packs() -> dict[str, Any]:
    """Built-in pack name -> resource. `default` is the base every other pack extends."""
    data = resources.files("keycensus.data")
    out = {"default": data.joinpath("default-policy.yml")}
    for f in data.joinpath("policies").iterdir():
        if f.name.endswith(".yml"):
            out[f.name[:-4]] = f
    return out


class Policy:
    """A policy pack: thresholds, rules and the metadata that make a scan's result reproducible.

    `name` and `version` say which pack it is; `digest` (SHA-256 of the merged content) says exactly what
    it contained, so an edit without a version bump still shows. `as_of` is the date rules are evaluated
    on: it decides which `effective` dates have passed and which `schedule` step applies."""

    def __init__(self, data: dict[str, Any], source: str = "builtin:default", base: str | None = None):
        self.data = data
        self.name = str(data.get("name", "custom"))
        self.version = str(data["version"]) if data.get("version") not in (None, "") else None
        self.effective = _as_date(data.get("effective"))
        self.review_by = _as_date(data.get("review_by"))
        self.rules: dict[str, dict] = data.get("rules") or {}
        self.source = source
        self.base = base
        self.as_of: date = datetime.now(UTC).date()
        self.digest = hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()

    # ------------------------------------------------------------ loading
    @classmethod
    def default(cls) -> Policy:
        return cls(yaml.safe_load(builtin_packs()["default"].read_text(encoding="utf-8")))

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        """A built-in pack by name (`default`, `nist-pqc`) or a YAML file. Packs are merged over the pack
        they extend (`extends:`, default `default`) so they list only what changes. Raises PolicyError."""
        ref = str(path) if path else "default"
        packs = builtin_packs()
        if ref == "default":
            return cls.default()
        if ref in packs and not Path(ref).exists():
            override, source = yaml.safe_load(packs[ref].read_text(encoding="utf-8")) or {}, f"builtin:{ref}"
        else:
            try:
                with open(ref, encoding="utf-8") as fh:
                    override = yaml.safe_load(fh) or {}
            except FileNotFoundError:
                raise PolicyError(f"no policy file {ref}, and no built-in pack of that name "
                                  f"(built-in: {', '.join(sorted(packs))})") from None  # fmt: skip
            source = ref
        if not isinstance(override, dict):
            raise PolicyError(f"{ref}: a policy pack is a YAML mapping")
        parent_name = str(override.get("extends") or "default")
        if parent_name == "default":
            parent = cls.default()
        elif parent_name in packs and parent_name != ref:
            parent = cls.load(parent_name)
        else:
            raise PolicyError(f"{ref}: extends {parent_name!r}, which is not a built-in pack")
        problems = validate_pack(override, known_rules=set(parent.rules), where=ref)
        if problems:
            raise PolicyError("\n".join(problems))
        merged = _deep_merge(parent.data, override)
        for rid, r in (override.get("rules") or {}).items():
            # a severity you set is the severity: the parent's grade for small curves does not outlive it
            if {"severity", "schedule"} & set(r) and "curves_below_384" not in r:
                merged["rules"][rid].pop("curves_below_384", None)
        for k in ("version", "effective", "review_by", "description", "references", "owner"):
            if k not in override:  # metadata describes this pack, never inherited from the parent
                merged.pop(k, None)
        merged["name"] = override.get("name", Path(ref).stem)
        merged.pop("extends", None)
        return cls(merged, source=source, base=parent.ref)

    # ------------------------------------------------------------ identity
    @property
    def ref(self) -> str:
        return f"{self.name}@{self.version or 'unversioned'}"

    def review_overdue(self, today: date | None = None) -> bool:
        return bool(self.review_by and (today or self.as_of) > self.review_by)

    def describe(self, today: date | None = None) -> dict[str, Any]:
        """What a scan records about the pack it used (inventory.json `policy_pack`)."""
        today = today or self.as_of
        upcoming = []
        for rid, r in sorted(self.rules.items()):
            eff = _as_date(r.get("effective"))
            if eff and eff > today and r.get("enabled", True):
                upcoming.append({"rule": rid, "from": eff.isoformat(), "change": "rule takes effect"})
            for grade, scope in ((r, ""), (r.get("curves_below_384") or {}, " for curves under 384 bits")):
                for step in grade.get("schedule") or []:
                    when = _as_date(step.get("from"))
                    if when and when > today:
                        upcoming.append({"rule": rid, "from": when.isoformat(),
                                         "change": f"severity {step['severity']}{scope}"})  # fmt: skip
        upcoming.sort(key=lambda u: (u["from"], u["rule"]))
        return {
            "name": self.name,
            "version": self.version,
            "ref": self.ref,
            "digest": self.digest,
            "source": self.source,
            "extends": self.base,
            "effective": self.effective.isoformat() if self.effective else None,
            "review_by": self.review_by.isoformat() if self.review_by else None,
            "review_overdue": self.review_overdue(today),
            "evaluated_on": today.isoformat(),
            "references": self.data.get("references") or [],
            "upcoming": upcoming,
        }

    # ------------------------------------------------------------ rules
    def enabled(self, rule: str) -> bool:
        return bool(self.rules.get(rule, {}).get("enabled", True))

    def in_effect(self, rule: str) -> bool:
        eff = _as_date(self.rules.get(rule, {}).get("effective"))
        return self.enabled(rule) and not (eff and eff > self.as_of)

    def severity(self, rule: str, default: str = "medium", small_curve: bool = False) -> str:
        """The rule's severity on `as_of`. `small_curve`: for a curve under 384 bits, which a rule can grade apart."""
        r = self.rules.get(rule, {})
        if small_curve and r.get("curves_below_384"):
            r = r["curves_below_384"]
        sev = str(r.get("severity", default))
        for step in sorted(r.get("schedule") or [], key=lambda st: _as_date(st.get("from")) or date.min):
            if (_as_date(step.get("from")) or date.min) <= self.as_of:
                sev = str(step["severity"])
        return sev

    def applies(self, rule: str, asset: CryptoAsset) -> bool:
        for scope in (self.data.get("applies_to") or {}, self.rules.get(rule, {}).get("applies_to") or {}):
            if scope.get("kinds") and asset.kind not in scope["kinds"]:
                return False
            if scope.get("sources") and asset.source not in scope["sources"]:
                return False
            if scope.get("source_types") and asset.source_type not in scope["source_types"]:
                return False
            if asset.source in (scope.get("exclude_sources") or []):
                return False
            if asset.source_type in (scope.get("exclude_source_types") or []):
                return False
        return True

    def finalize(self, finding: Finding, asset: CryptoAsset | None) -> Finding | None:
        """Apply the pack to a finding a rule produced: drop it when the rule is off, not yet in effect or
        does not apply to the asset; otherwise stamp the pack version and the pack's controls/references."""
        rid = finding.rule_id
        if not self.in_effect(rid) or (asset is not None and not self.applies(rid, asset)):
            return None
        r = self.rules.get(rid, {})
        if r.get("controls"):
            finding.controls = list(r["controls"])
        for ref in r.get("references") or []:
            if ref not in finding.references:
                finding.references.append(ref)
        finding.policy = self.ref
        return finding

    def cryptoperiod_days(self, asset: CryptoAsset) -> int:
        cp = self.data.get("cryptoperiod_days") or {}
        for purpose in asset.purposes:
            if purpose in (cp.get("by_purpose") or {}):
                return int(cp["by_purpose"][purpose])
        by_alg = cp.get("by_algorithm") or {}
        if asset.algorithm in by_alg:
            return int(by_alg[asset.algorithm])
        return int(cp.get("default", 365))

    def max_validity_days(self, issued: date) -> int:
        """Longest validity allowed for a certificate issued on this date: one number, or dated steps."""
        limit = (self.data.get("certificate") or {}).get("max_validity_days") or DEFAULT_MAX_VALIDITY
        if not isinstance(limit, list):
            return int(limit)
        steps = sorted(limit, key=lambda st: _as_date(st.get("from")) or date.min)
        due = [st for st in steps if (_as_date(st.get("from")) or date.min) <= issued]
        return int((due[-1] if due else steps[0])["days"])

    def cert(self, key: str, default: int) -> int:
        return int((self.data.get("certificate") or {}).get(key, default))


def validate_pack(pack: dict, known_rules: set[str], where: str = "policy") -> list[str]:
    """Problems that would make a pack mean something other than what its author wrote. An unknown rule
    id is an error, because a typo would otherwise switch nothing off and nobody would notice."""
    out: list[str] = []
    for k in pack:
        if k not in PACK_KEYS:
            out.append(f"{where}: unknown key {k!r} (known: {', '.join(sorted(PACK_KEYS))})")
    if "version" in pack and not str(pack.get("version") or "").strip():
        out.append(f"{where}: version is empty")
    for k in ("effective", "review_by"):
        try:
            _as_date(pack.get(k))
        except (TypeError, ValueError):
            out.append(f"{where}: {k} {pack.get(k)!r} is not a date (YYYY-MM-DD)")
    eff, rev = (_safe_date(pack.get("effective")), _safe_date(pack.get("review_by")))
    if eff and rev and rev <= eff:
        out.append(f"{where}: review_by {rev} is not after effective {eff}")
    for ref in pack.get("references") or []:
        if not isinstance(ref, dict) or not ref.get("id"):
            out.append(f"{where}: each reference needs an id (and ideally a title and url): {ref!r}")
    out += _validate_applies(pack.get("applies_to"), f"{where}: applies_to")
    out += _validate_max_validity((pack.get("certificate") or {}).get("max_validity_days"), where)
    rules = pack.get("rules") or {}
    if not isinstance(rules, dict):
        return out + [f"{where}: rules must be a mapping of rule id to settings"]
    for rid, r in rules.items():
        at = f"{where}: rules.{rid}"
        if rid not in known_rules:
            close = difflib.get_close_matches(rid, sorted(known_rules), n=1)
            out.append(f"{at}: unknown rule" + (f" (did you mean {close[0]}?)" if close else ""))
            continue
        if not isinstance(r, dict):
            out.append(f"{at}: expected a mapping such as {{enabled: false}} or {{severity: high}}")
            continue
        for k in r:
            if k not in RULE_KEYS:
                out.append(f"{at}: unknown setting {k!r} (known: {', '.join(sorted(RULE_KEYS))})")
        if "enabled" in r and not isinstance(r["enabled"], bool):
            out.append(f"{at}: enabled must be true or false")
        out += _validate_grade(r, at)
        if "effective" in r and _safe_date(r["effective"]) is None:
            out.append(f"{at}: effective {r['effective']!r} is not a date (YYYY-MM-DD)")
        if "curves_below_384" in r:
            out += _validate_small_curves(rid, r["curves_below_384"], at)
        for k in ("controls", "references"):
            if k in r and not (isinstance(r[k], list) and all(isinstance(x, str) for x in r[k])):
                out.append(f"{at}: {k} must be a list of ids")
        out += _validate_applies(r.get("applies_to"), f"{at}: applies_to")
    return out


def _validate_grade(r: dict, at: str) -> list[str]:
    """A severity, and the dated steps that change it."""
    out = []
    if "severity" in r and r["severity"] not in SEVERITY_LEVELS:
        out.append(f"{at}: severity {r['severity']!r} is not one of {', '.join(SEVERITY_LEVELS)}")
    for i, step in enumerate(r.get("schedule") or []):
        if not isinstance(step, dict) or _safe_date(step.get("from")) is None:
            out.append(f"{at}: schedule[{i}] needs a from: date")
        elif step.get("severity") not in SEVERITY_LEVELS:
            out.append(f"{at}: schedule[{i}] severity {step.get('severity')!r} is not one of "
                       f"{', '.join(SEVERITY_LEVELS)}")  # fmt: skip
    return out


def _validate_small_curves(rid: str, block: Any, at: str) -> list[str]:
    where = f"{at}: curves_below_384"
    if rid not in SMALL_CURVE_RULES:
        return [f"{where} only applies to {', '.join(sorted(SMALL_CURVE_RULES))}"]
    if not isinstance(block, dict) or "severity" not in block or set(block) - {"severity", "schedule"}:
        return [f"{where} needs a severity, and optionally a schedule"]
    return _validate_grade(block, where)


def _safe_date(v: Any) -> date | None:
    try:
        return _as_date(v)
    except (TypeError, ValueError):
        return None


def _validate_max_validity(limit: Any, where: str) -> list[str]:
    at = f"{where}: certificate.max_validity_days"
    if limit is None or (isinstance(limit, int) and not isinstance(limit, bool) and limit > 0):
        return []
    if not isinstance(limit, list) or not limit:
        return [f"{at}: expected a number of days, or a list of {{from: date, days: number}}"]
    out = []
    for i, step in enumerate(limit):
        days = step.get("days") if isinstance(step, dict) else None
        if not isinstance(days, int) or isinstance(days, bool) or days <= 0:
            out.append(f"{at}[{i}] needs days: a positive number")
        elif "from" in step and _safe_date(step["from"]) is None:
            out.append(f"{at}[{i}] from {step['from']!r} is not a date (YYYY-MM-DD)")
    return out


def _validate_applies(scope: Any, at: str) -> list[str]:
    if scope is None:
        return []
    if not isinstance(scope, dict):
        return [f"{at}: expected a mapping"]
    out = [
        f"{at}: unknown key {k!r} (known: {', '.join(sorted(APPLIES_KEYS))})" for k in scope if k not in APPLIES_KEYS
    ]
    for k, v in scope.items():
        if k in APPLIES_KEYS and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            out.append(f"{at}: {k} must be a list")
    return out


# Blocks a custom policy replaces wholesale (your numbers are the numbers);
# everything else (notably `rules`) merges per key so you only list what changes.
_REPLACE_WHOLE = {"cryptoperiod_days", "certificate"}


def _deep_merge(base: dict, override: dict, _top: bool = True) -> dict:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and not (_top and k in _REPLACE_WHOLE):
            out[k] = _deep_merge(out[k], v, _top=False)
        else:
            out[k] = v
    return out


def diff_policies(old: Policy, new: Policy) -> list[dict[str, Any]]:
    """What changed between two packs, rule by rule and threshold by threshold (for review before rollout)."""
    out: list[dict[str, Any]] = []
    for k in ("name", "version", "effective", "review_by"):
        ov, nv = old.data.get(k), new.data.get(k)
        if str(ov) != str(nv):
            out.append({"what": k, "before": ov, "after": nv})
    for block in ("cryptoperiod_days", "certificate", "applies_to"):
        ov, nv = old.data.get(block), new.data.get(block)
        if ov != nv:
            out.append({"what": block, "before": ov, "after": nv})
    for rid in sorted(set(old.rules) | set(new.rules)):
        ov, nv = old.rules.get(rid), new.rules.get(rid)
        if ov == nv:
            continue
        for k in sorted(set(ov or {}) | set(nv or {})):
            a, b = (ov or {}).get(k), (nv or {}).get(k)
            if a != b:
                out.append({"what": f"rules.{rid}.{k}", "before": a, "after": b})
    return out


# ---------------------------------------------------------------- rule helpers
def _f(policy: Policy, rule: str, asset: CryptoAsset, title: str, detail: str, remediation: str,
       controls: list[str], refs: list[str] | None = None, default_sev: str = "medium") -> Finding:  # fmt: skip
    return Finding(
        rule_id=rule,
        severity=policy.severity(rule, default_sev, transitions.is_small_curve(asset)),
        title=title,
        detail=detail,
        remediation=remediation,
        asset_id=asset.id,
        asset_name=asset.name,
        source=asset.source,
        controls=controls,
        references=refs or [],
    )


Rule = Callable[[Policy, CryptoAsset], Iterable[Finding]]


# ---------------------------------------------------------------- rules
def _verify_only(a: CryptoAsset) -> bool:
    """A public key that is not known to sign anything new: NIST allows verifying old signatures (legacy use)."""
    if a.kind != KIND_KEY:
        return False
    purposes = {x.lower() for x in a.purposes}
    return purposes == {"verify"} or (a.key_type == "public-key" and "sign" not in purposes)


def _pairing(a: CryptoAsset) -> bool:
    return a.curve in transitions.PAIRING_CURVES


def rule_pairing(p: Policy, a: CryptoAsset):
    """Pairing-based cryptography (BLS12-381, BN254): in code, or in a package that exists for it."""
    ex = a.extra or {}
    why = ("The joint statement of ODNI, ONCD, NSA, CISA and NIST of 30 December 2026 puts pairing-based "
           "cryptography among the most vulnerable, to be mitigated immediately.")  # fmt: skip
    if a.kind in (KIND_KEY, KIND_CERTIFICATE, KIND_ALGORITHM) and _pairing(a):
        yield _f(p, "pairing-based-crypto", a, f"{a.curve}: pairing-based cryptography",
                 f"{a.name}: {_where(a)}. {why}",
                 "Find what it protects (BLS signatures, anonymous credentials, zero-knowledge proofs, identity-based "
                 "encryption). NIST has no post-quantum replacement for aggregation or pairings: use separate ML-DSA "
                 "signatures where you can, and until then add a second approved signature or limit exposure.",
                 ["US-PQC-STATEMENT-2026", "PCI-DSS-4.0:12.3.3"], default_sev="high")  # fmt: skip
    elif a.kind == KIND_LIBRARY and ex.get("pairing"):
        projects = ", ".join(ex.get("projects") or []) or a.location
        yield _f(p, "pairing-based-crypto", a, f"{a.name} brings pairing-based cryptography",
                 f"{projects} depends on {ex.get('package')} ({ex.get('does')}). {why}",
                 "Check whether the application calls it or another package pulled it in. If it is used, find what it "
                 "protects and plan its replacement; if not, remove it.",
                 ["US-PQC-STATEMENT-2026", "PCI-DSS-4.0:12.3.4"], default_sev="high")  # fmt: skip


def rule_weak_algorithm(p: Policy, a: CryptoAsset):
    if a.algorithm == ALG_DSA and a.kind in (KIND_KEY, KIND_CERTIFICATE, KIND_ALGORITHM) and not _verify_only(a):
        yield _f(p, "weak-algorithm", a,
                 f"{a.display_algorithm}: NIST disallows DSA signatures",
                 f"{a.name} uses {a.display_algorithm}. NIST disallows signing with DSA at every key size (SP 800-131A "
                 "Rev. 3); verifying signatures made while it was allowed is legacy use. The joint statement of "
                 "30 December 2026 puts DSA among the algorithms to mitigate immediately.",
                 "Stop signing with this key and replace it: ML-DSA where the software supports it, else ECDSA P-384 "
                 "or RSA-3072 for now. Keep the public key only to verify existing signatures.",
                 ["NIST-SP-800-131A", "US-PQC-STATEMENT-2026", "PCI-DSS-4.0:12.3.3"], default_sev="high")  # fmt: skip
        return
    if a.kind in (KIND_KEY, KIND_CERTIFICATE, KIND_ALGORITHM) and a.algorithm in WEAK_ALGORITHMS:
        yield _f(p, "weak-algorithm", a,
                 f"{a.algorithm} is a broken or deprecated algorithm",
                 f"{a.name} uses {a.display_algorithm}. {strength.assess(a).note}",
                 "Re-encrypt / re-sign with AES-256 (or ML-KEM/ML-DSA for public-key) and destroy this key.",
                 ["PCI-DSS-4.0:3.5.1", "PCI-DSS-4.0:3.7.5", "NIST-SP-800-131A"], default_sev="high")  # fmt: skip


def rule_weak_key_size(p: Policy, a: CryptoAsset):
    if a.algorithm == ALG_DSA and not _verify_only(a):
        return  # weak-algorithm covers DSA at every size
    if a.kind in (KIND_KEY, KIND_CERTIFICATE, KIND_ALGORITHM) and strength.is_weak_key_size(a):
        yield _f(p, "weak-key-size", a,
                 f"{a.display_algorithm} is below the strong-cryptography minimum",
                 f"{a.name}: PCI DSS strong cryptography requires RSA/DSA/DH ≥ 2048, ECC ≥ 224, AES ≥ 128 bits.",
                 "Generate a replacement key of adequate size and retire this one.",
                 ["PCI-DSS-4.0:3.7.1", "PCI-DSS-4.0:3.5.1", "NIST-SP-800-131A"], default_sev="high")  # fmt: skip


def rule_deprecated_signature_hash(p: Policy, a: CryptoAsset):
    if a.self_signed and (a.extra or {}).get("is_ca"):
        return  # a root is trusted because it is in the trust store: nothing checks the signature it put on itself
    if a.kind == KIND_CERTIFICATE and (a.signature_hash or "").upper() in WEAK_HASHES:
        yield _f(p, "deprecated-signature-hash", a,
                 f"Certificate signed with {a.signature_hash}",
                 f"{a.name} is signed with {a.signature_algorithm}; {a.signature_hash} collisions are practical.",
                 "Re-issue the certificate with SHA-256 or stronger.",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:3.7.5", "NIST-SP-800-131A", "NIST-IR-8547"],
                 default_sev="high")  # fmt: skip


def rule_rotation_overdue(p: Policy, a: CryptoAsset):
    if a.kind != KIND_KEY or a.state not in (STATE_ACTIVE, STATE_UNKNOWN):
        return
    days = a.days_since_rotation
    if days is None:
        return
    limit = p.cryptoperiod_days(a)
    if days > limit:
        yield _f(p, "rotation-overdue", a,
                 f"Key is {days:.0f} days old, cryptoperiod is {limit} days",
                 f"{a.name} ({a.display_algorithm}) was last rotated {days:.0f} days ago.",
                 "Rotate the key (create a new version, re-wrap/re-encrypt as needed, retire the old material).",
                 ["PCI-DSS-4.0:3.7.4", "NIST-SP-800-57"])  # fmt: skip


def rule_rotation_disabled(p: Policy, a: CryptoAsset):
    if a.kind == KIND_KEY and a.rotation_enabled is False and a.state == STATE_ACTIVE:
        yield _f(p, "rotation-disabled", a,
                 "Automatic rotation is available but switched off",
                 f"{a.name} in {a.source} supports automatic rotation and it is disabled.",
                 "Enable automatic rotation (or document the manual rotation procedure and evidence).",
                 ["PCI-DSS-4.0:3.7.4"], default_sev="low")  # fmt: skip


def _hardcoded(a: CryptoAsset) -> bool:
    """A key committed to source, or held in Terraform state: hardcoded-private-key or terraform-state-private-key
    says everything, and storage findings would repeat it."""
    ex = a.extra or {}
    return bool(ex.get("hardcoded") or (ex.get("terraform") or {}).get("secret_in_state"))


def rule_no_creation_date(p: Policy, a: CryptoAsset):
    if (
        a.kind == KIND_KEY
        and a.created is None
        and a.last_rotated is None
        and not _hardcoded(a)
        and not (a.extra or {}).get("git_signing_key")
        and a.source_type != "terraform"
    ):  # a signature does not carry its key's creation date; plans and state record none
        yield _f(p, "no-creation-date", a,
                 "No creation date: cryptoperiod cannot be assessed",
                 f"{a.name} in {a.source} reports no creation/rotation timestamp.",
                 "Record key creation dates in the source system or a key register "
                 "(PCI DSS 3.6.1.1 / 12.3.3 inventory).",
                 ["PCI-DSS-4.0:12.3.3", "PCI-DSS-4.0:3.6.1.1"], default_sev="info")  # fmt: skip


def rule_cert_expiry(p: Policy, a: CryptoAsset):
    if a.kind != KIND_CERTIFICATE or a.days_until_expiry is None:
        return
    d = a.days_until_expiry
    left = "in less than a day" if round(d) < 1 else f"in {d:.0f} day{'' if round(d) == 1 else 's'}"
    if d < 0 and a.self_signed and (a.extra or {}).get("is_ca") and fix_owner.classify(a)[0] != fix_owner.YOU:
        yield _f(p, "ca-bundle-expired-root", a, "Expired public root in a CA bundle",
                 f"{a.name} expired {-d:.0f} days ago. It is a public CA's root in a list of trusted roots, not a "
                 "certificate you use, and an expired root is simply ignored.",
                 "Nothing urgent: updating the package or the operating system that ships the list removes it.",
                 ["PCI-DSS-4.0:4.2.1"], default_sev="low")  # fmt: skip
    elif d < 0:
        yield _f(p, "cert-expired", a, "Certificate has EXPIRED",
                 f"{a.name} expired {-d:.0f} days ago.",
                 "Renew immediately; anything validating it is failing or about to.",
                 ["PCI-DSS-4.0:4.2.1"], default_sev="critical")  # fmt: skip
    elif d < p.cert("expiring_critical_days", 7):
        yield _f(p, "cert-expiring-critical", a, f"Certificate expires {left}",
                 f"{a.name} expires on {a.expires:%Y-%m-%d}.", "Renew now.",
                 ["PCI-DSS-4.0:4.2.1"], default_sev="high")  # fmt: skip
    elif d < p.cert("expiring_soon_days", 30):
        yield _f(p, "cert-expiring-soon", a, f"Certificate expires {left}",
                 f"{a.name} expires on {a.expires:%Y-%m-%d}.", "Schedule renewal.",
                 ["PCI-DSS-4.0:4.2.1"])  # fmt: skip


def rule_cert_self_signed(p: Policy, a: CryptoAsset):
    if a.kind == KIND_CERTIFICATE and a.self_signed and a.source_type != "vault-pki":
        yield _f(p, "cert-self-signed", a, "Self-signed certificate",
                 f"{a.name} is self-signed (subject == issuer).",
                 "Fine for a private root CA; for a server cert, issue from a managed CA so trust can be revoked.",
                 ["PCI-DSS-4.0:4.2.1"], default_sev="info")  # fmt: skip


def rule_cert_long_validity(p: Policy, a: CryptoAsset):
    # The limit is for end-entity certificates. CA certificates are meant to outlive what they issue.
    if (a.kind == KIND_CERTIFICATE and a.created and a.expires and not a.self_signed
            and not (a.extra or {}).get("is_ca")):  # fmt: skip
        validity = (a.expires - a.created).days
        limit = p.max_validity_days(a.created.date())
        if validity > limit:
            yield _f(p, "cert-long-validity", a, f"Certificate valid for {validity} days",
                     f"{a.name} has a {validity}-day validity; the policy allows {limit} for a certificate issued "
                     f"on {a.created:%Y-%m-%d}.",
                     "Shorter-lived certificates limit the blast radius of a key compromise.",
                     ["PCI-DSS-4.0:3.7.4"], default_sev="info")  # fmt: skip


def _tunnel_key(a: CryptoAsset) -> bool:
    """A WireGuard interface key, or a key or static key inside an OpenVPN configuration. The tunnel asset (and,
    for OpenVPN, the certificate) carries the quantum finding, and the daemon needs the key in a file, so only the
    file checks (who can read it, home directory, git working tree) apply to the key itself."""
    ex = a.extra or {}
    return a.kind == KIND_KEY and bool(ex.get("wireguard_interface") or ex.get("openvpn_block") == "key"
                                       or ex.get("openvpn_static_key"))  # fmt: skip


def _ssh_host_key(a: CryptoAsset) -> bool:
    """An SSH server's own key: sshd reads it from a file, so 'make it non-exportable' is no advice."""
    return bool(re.search(r"/ssh_host_[a-z0-9]+_key$", a.location or ""))


def rule_key_exportable(p: Policy, a: CryptoAsset):
    if _ssh_host_key(a):
        return
    if (a.kind == KIND_KEY and a.exportable is True and a.key_type != "public-key" and not _hardcoded(a)
            and not _tunnel_key(a)):  # fmt: skip
        yield _f(p, "key-exportable", a, "Key is marked exportable / extractable",
                 f"{a.name} in {a.source} can be exported in plaintext or wrapped form.",
                 "Unless there is a documented backup/escrow need, regenerate as non-exportable.",
                 ["PCI-DSS-4.0:3.7.3", "PCI-DSS-4.0:3.6.1"])  # fmt: skip


def rule_key_software_backed(p: Policy, a: CryptoAsset):
    if (a.kind == KIND_KEY and a.hardware_backed is False and a.key_type != "public-key"
            and set(a.purposes) & PROTECTIVE_PURPOSES and not _hardcoded(a) and not _tunnel_key(a)):  # fmt: skip
        yield _f(p, "key-software-backed", a, "Key material lives in software, not an HSM",
                 f"{a.name} in {a.source} is not hardware-backed.",
                 "Move high-value keys (KEKs, PAN-encrypting keys, CA keys) into an HSM or a KMS with HSM backing.",
                 ["PCI-DSS-4.0:3.6.1", "NIST-FIPS-140-3"], default_sev="low")  # fmt: skip


def rule_key_not_active(p: Policy, a: CryptoAsset):
    if a.kind == KIND_KEY and a.state not in (STATE_ACTIVE, STATE_UNKNOWN):
        yield _f(p, "key-not-active", a, f"Key state is '{a.state}'",
                 f"{a.name} in {a.source} is {a.state}.",
                 "Confirm it is scheduled for destruction and nothing still references it.",
                 ["PCI-DSS-4.0:3.7.5"], default_sev="info")  # fmt: skip


_SSH_PLAN = (
    "Nothing to replace today. Put it in the plan: once both ends run OpenSSH 10.6 or later, make a new "
    "ssh-mldsa44-ed25519 key, add it, check that it logs in, and only then remove this one."
)


def _ssh_key(a: CryptoAsset) -> bool:
    return a.kind == KIND_KEY and bool(re.search(r"/\.ssh/|/ssh_host_[a-z0-9]+_key|authorized_keys|known_hosts",
                                                 a.location or ""))  # fmt: skip


def rule_quantum(p: Policy, a: CryptoAsset):
    if a.kind == KIND_PROTOCOL or _tunnel_key(a):
        return
    s = strength.assess(a)
    if _pairing(a) or (a.algorithm == ALG_DSA and not _verify_only(a)):
        return  # pairing-based-crypto and weak-algorithm ask for action now, not a place in the plan
    if s.quantum_class == strength.QUANTUM_VULNERABLE and a.algorithm not in WEAK_ALGORITHMS:
        # Certificates only carry public keys: the exposure is signature forgery, not decryption.
        encrypts = (a.kind in (KIND_KEY, KIND_ALGORITHM) and a.algorithm not in SIGNATURE_ONLY_ALGORITHMS
                    and bool({"encrypt", "decrypt", "wrap", "unwrap", "derive"} & set(a.purposes)))  # fmt: skip
        if encrypts:
            yield _f(p, "quantum-vulnerable-encryption", a,
                     f"{a.display_algorithm} protects confidentiality and is quantum-vulnerable",
                     f"{a.name}: data encrypted or wrapped under this key can be harvested now and "
                     f"decrypted once a CRQC exists. {s.note}",
                     "Prioritise for ML-KEM migration (ML-KEM-768 is NIST's default; a hybrid is an accepted "
                     "bridge, not the end state); shorten the lifetime of data protected by it.",
                     ["NIST-IR-8547", "US-EO-14412", "PCI-DSS-4.0:12.3.3"])  # fmt: skip
        else:
            yield _f(p, "quantum-vulnerable", a,
                     f"{a.display_algorithm} is quantum-vulnerable",
                     f"{a.name}: {s.note}",
                     _SSH_PLAN if _ssh_key(a) else
                     "Add to the PQC migration plan required by PCI DSS 12.3.3; "
                     "target ML-DSA / SLH-DSA for signatures.",
                     ["NIST-IR-8547", "US-EO-14412", "PCI-DSS-4.0:12.3.3"], default_sev="low")  # fmt: skip
    elif s.quantum_class == strength.QUANTUM_REDUCED:
        # Not a NIST requirement: IR 8547 keeps AES-128/192. A margin note for long-lived data, so no control.
        yield _f(p, "quantum-reduced", a,
                 f"{a.display_algorithm}: reduced strength against quantum attack",
                 f"{a.name}: {s.note}",
                 "No action required by NIST. Prefer 256-bit keys for data that must stay confidential for decades.",
                 [], default_sev="info")  # fmt: skip


def rule_unknown_algorithm(p: Policy, a: CryptoAsset):
    if a.kind != KIND_PROTOCOL and a.algorithm == ALG_UNKNOWN:
        yield _f(p, "unknown-algorithm", a, "Algorithm could not be determined",
                 f"{a.name} in {a.source}: the collector could not identify the algorithm.",
                 "Check the source's metadata; an inventory with unknowns fails PCI DSS 12.3.3.",
                 ["PCI-DSS-4.0:12.3.3"], default_sev="info")  # fmt: skip


def rule_adcs_template_weak_key_size(p: Policy, a: CryptoAsset):
    """An AD CS CA that publishes a template allowing weak keys will keep issuing weak certificates."""
    if a.kind != KIND_CERTIFICATE:
        return
    for t in (a.extra or {}).get("templates") or []:
        size, alg = t.get("min_key_size"), t.get("key_algorithm")
        if not size or not alg:
            continue
        probe = CryptoAsset(source=a.source, source_type=a.source_type, kind=KIND_KEY, name=t.get("name", "?"),
                            native_id="template", algorithm=alg, key_size=int(size))  # fmt: skip
        if strength.is_weak_key_size(probe):
            yield _f(p, "adcs-template-weak-key-size", a,
                     f"Template {t.get('name')} allows {alg}-{size} keys",
                     f"{a.name} publishes certificate template {t.get('name')}, whose minimum key size is "
                     f"{alg}-{size}. Every certificate enrolled from it can be below the strong-cryptography minimum.",
                     "Raise msPKI-Minimal-Key-Size to 2048 (RSA) or move to an ECDSA P-384 template, "
                     "supersede the old template, and re-enroll the certificates issued from it.",
                     ["PCI-DSS-4.0:3.7.1", "NIST-SP-800-131A"])  # fmt: skip


def rule_key_exchange(p: Policy, a: CryptoAsset):
    """TLS 1.3 groups and SSH kex: classical (harvest-now-decrypt-later) or hybrid (allowed, temporary)."""
    if a.kind != KIND_PROTOCOL or not a.key_exchange:
        return
    q, note = strength.key_exchange_class(a.key_exchange)
    info = (a.extra or {}).get("key_exchange") or {}
    pq = [g for g in info.get("pq_supported") or [] if g != a.key_exchange]
    proto = a.protocol or "the endpoint"
    if q == strength.QUANTUM_VULNERABLE:
        seen = (a.extra or {}).get("capture") or {}
        if info.get("probe") == "passive" and seen.get("pq_offered_but_not_chosen"):
            fix = (f"In {seen['pq_offered_but_not_chosen']} of the sessions recorded, the client offered a "
                   f"post-quantum group and the server still chose {a.key_exchange}: the server is the one to "
                   "change. Enable X25519MLKEM768 on it (OpenSSL 3.5+, BoringSSL, Go 1.24+, current load "
                   "balancers and CDNs) and prefer it.")  # fmt: skip
        elif info.get("probe") == "passive" and pq:
            fix = (f"The server already negotiates {', '.join(pq)} with clients that offer it; the sessions on "
                   f"{a.key_exchange} come from clients that do not. Update those clients' TLS or SSH libraries "
                   "(extra.capture counts the sessions), then require the hybrid on the server.")  # fmt: skip
        elif pq and all("kyber" in g.lower() for g in pq) and proto in ("TLS", "QUIC"):
            fix = (f"The server's only post-quantum option is {', '.join(pq)}, a draft from before the "
                   "standard that browsers and current libraries no longer accept, so moving it first would change "
                   "nothing. Upgrade the program "
                   "that ends TLS here to one with X25519MLKEM768. This draft is what programs built with Go 1.23 "
                   "offer, such as Traefik 3.3: a release built with Go 1.24 or later offers the standard hybrid by "
                   "default.")  # fmt: skip
        elif pq:
            fix = (f"The server already accepts {', '.join(pq)} but prefers {a.key_exchange}: put the hybrid first "
                   "in its group / kex preference order.")  # fmt: skip
        elif info.get("probe") == "configuration" and info.get("fix"):
            fix = info["fix"]
        elif proto == "SSH":
            fix = "Enable mlkem768x25519-sha256 (OpenSSH 9.9+) and list it first in KexAlgorithms."
        elif proto == "OPC UA":
            fix = ("OPC UA has no post-quantum security policy yet, so there is nothing to switch on today. Keep "
                   "the strongest policy the clients support (ECC_nistP384, or Aes256_Sha256_RsaPss with a 3072-bit "
                   "or larger certificate), keep OPC UA traffic on segmented plant networks, and track the OPC "
                   "Foundation's post-quantum work for this server's vendor.")  # fmt: skip
        elif proto == "QUIC":
            fix = ("HTTP/3 often runs in its own stack, so enabling the hybrid for TLS on TCP may not reach it: turn "
                   "on X25519MLKEM768 in the QUIC configuration as well (nginx 1.27+ built with OpenSSL 3.5, "
                   "Caddy and quic-go 0.50+, HAProxy with OpenSSL 3.5, or the CDN's post-quantum setting for "
                   "HTTP/3). Until then, turning HTTP/3 off sends clients back to TCP.")  # fmt: skip
        elif proto == "WireGuard":
            psk = (a.extra or {}).get("wireguard") or {}
            fix = (
                "WireGuard has no post-quantum key exchange and no setting to add one. Give every peer a "
                "PresharedKey (`wg genpsk`, exchanged out of band and rotated, or rotated automatically by "
                "Rosenpass): it is mixed into the handshake, so recorded traffic stays protected as long as the "
                "preshared key does. For a standard post-quantum tunnel, use IKEv2 with ML-KEM (RFC 9370)."
            )
            if psk.get("peers") and psk.get("peers_with_preshared_key") == psk.get("peers"):
                fix = ("Every peer already has a PresharedKey, which protects recorded traffic as long as the "
                       "preshared keys stay secret: keep them out of the configuration repository and rotate them "
                       "(Rosenpass does this automatically). The Curve25519 handshake itself has no post-quantum "
                       "replacement in WireGuard.")  # fmt: skip
        elif proto == "OpenVPN":
            fix = ("OpenVPN's TLS control channel takes the hybrid like any TLS client or server: with OpenVPN 2.6 "
                   "or later built against OpenSSL 3.5+, put X25519MLKEM768 first in `tls-groups` (or drop "
                   "`tls-groups` and let OpenSSL 3.5's defaults offer it), on both ends, and keep "
                   "`tls-version-min 1.3`. The data channel keys come from this handshake, so this is what protects "
                   "recorded tunnel traffic.")  # fmt: skip
        elif proto == "DTLS":
            fix = ("Hybrid key exchange needs DTLS 1.3: enable DTLS 1.3 and X25519MLKEM768 in the service's DTLS "
                   "library (OpenSSL 4.1+ has DTLS 1.3 and, from 3.5, ML-KEM; wolfSSL 5.x has both), or take the "
                   "vendor's release that adds them. DTLS 1.2 has no post-quantum key exchange.")  # fmt: skip
            if a.protocol_version == "DTLSv1.3":
                fix = ("The service already runs DTLS 1.3: offer X25519MLKEM768 in its group list (OpenSSL 3.5+ "
                       "and wolfSSL 5.x have it) and put it first.")  # fmt: skip
        elif proto == "IKEv2":
            fix = ("Add ML-KEM-768 as an additional key exchange (RFC 9370) to the IKE proposal, keeping the (EC)DH "
                   "group: in strongSwan 6.0+ for example `proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768`; "
                   "on other gateways, the vendor's post-quantum or RFC 9370 setting. Clients must support it "
                   "too.")  # fmt: skip
        else:
            fix = ("Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, current load balancers and CDNs) and "
                   "prefer it.")  # fmt: skip
        if info.get("probe") == "configuration" and info.get("note"):
            note = f"{note} {info['note']}"
        yield _f(p, "quantum-vulnerable-key-exchange", a,
                 f"{proto} key exchange {a.key_exchange} is quantum-vulnerable",
                 f"{a.name}: {note}", fix,
                 ["NIST-IR-8547", "US-EO-14412", "PCI-DSS-4.0:12.3.3"])  # fmt: skip
    elif q == strength.QUANTUM_HYBRID:
        yield _f(p, "hybrid-key-exchange", a,
                 f"{proto} key exchange {a.key_exchange} is hybrid: allowed, but temporary",
                 f"{a.name}: {note}",
                 "Nothing to fix today. Track it: plan the second move to ML-KEM only when your clients support it.",
                 ["NIST-IR-8547"], default_sev="info")  # fmt: skip


_PQ_KINDS = (strength.QUANTUM_HYBRID, strength.QUANTUM_SAFE)


def rule_quic_key_exchange_differs(p: Policy, a: CryptoAsset):
    """HTTP/3 (QUIC) and TLS on TCP for the same host do not agree on post-quantum key exchange."""
    if a.kind != KIND_PROTOCOL or a.protocol != "QUIC" or not a.key_exchange:
        return
    tcp = (a.extra or {}).get("tcp_key_exchange")
    if not tcp:
        return
    quic_pq = strength.key_exchange_class(a.key_exchange)[0] in _PQ_KINDS
    tcp_pq = strength.key_exchange_class(tcp)[0] in _PQ_KINDS
    if quic_pq == tcp_pq:
        return
    tcp_ep = (a.extra or {}).get("tcp_endpoint") or "TCP"
    if tcp_pq:
        yield _f(p, "quic-key-exchange-differs", a,
                 f"HTTP/3 on {a.name} uses {a.key_exchange} while TCP uses {tcp}",
                 f"TLS over TCP on {tcp_ep} negotiates the post-quantum hybrid {tcp}, but QUIC on {a.name} "
                 f"negotiates the classical {a.key_exchange}. Browsers move to HTTP/3 as soon as a site "
                 "advertises it, so much of this host's traffic takes the classical path and can be recorded now "
                 "and decrypted later, although the TLS configuration looks migrated.",
                 "Enable X25519MLKEM768 in the QUIC / HTTP/3 stack too (it is often configured separately from "
                 "TLS on TCP), or stop advertising HTTP/3 (Alt-Svc, the HTTPS DNS record) until it is.",
                 ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="medium")  # fmt: skip
    else:
        yield _f(p, "quic-key-exchange-differs", a,
                 f"HTTP/3 on {a.name} uses {a.key_exchange} but TCP still uses {tcp}",
                 f"QUIC on {a.name} negotiates the post-quantum hybrid {a.key_exchange}, but TLS over TCP on "
                 f"{tcp_ep} negotiates the classical {tcp}. Clients that cannot use HTTP/3 (blocked UDP, older "
                 "clients, API clients and most server-to-server traffic) get the classical key exchange.",
                 "Enable X25519MLKEM768 for TLS on TCP as well, so every client gets the hybrid.",
                 ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="medium")  # fmt: skip


_WEAK_SIGNATURE_HASHES = {"MD5", "SHA-1", "RIPEMD-160"}


def rule_git_signatures(p: Policy, a: CryptoAsset):
    """Git signing keys that sign with a broken hash, and repositories with unsigned commits in the window."""
    ex = a.extra or {}
    if a.kind == KIND_KEY and ex.get("git_signing_key"):
        weak = sorted(set(ex.get("signature_hashes") or []) & _WEAK_SIGNATURE_HASHES)
        if weak:
            n = ex.get("commits_signed", 0) + ex.get("tags_signed", 0)
            yield _f(p, "git-signature-weak-hash", a,
                     f"Commits signed with {', '.join(weak)}",
                     f"{a.name} signed {n} commits or tags in {', '.join(ex.get('repositories') or [])} with "
                     f"{', '.join(weak)}. SHA-1 collisions are practical (SHAttered, 2017; chosen-prefix, 2020), "
                     "so a signature over a SHA-1 digest can be moved to different content.",
                     "Set the signer's preferred digest to SHA-256 or SHA-512 (GnuPG: `personal-digest-preferences "
                     "SHA512 SHA384 SHA256` in gpg.conf), or move to an SSH signing key (`gpg.format ssh`), which "
                     "always uses SHA-256 or SHA-512.",
                     ["NIST-SP-800-131A", "PCI-DSS-4.0:4.2.1", "NIST-SP-800-218:PS.1.1"],
                     default_sev="medium")  # fmt: skip
        return
    info = ex.get("git_signing") if a.kind == KIND_PROTOCOL else None
    if info and info.get("unsigned") and info.get("signed"):
        yield _f(p, "git-commits-unsigned", a,
                 f"{info['unsigned']} of {info['commits']} commits are unsigned",
                 f"{info['repository']} has signed commits, so signing is expected, but {info['unsigned']} of the "
                 f"{info['commits']} commits since {info['since']} are unsigned and cannot be tied to a key.",
                 "Require signed commits on the protected branches (GitHub and GitLab both have a rule for it) and "
                 "set `commit.gpgsign true` for the people who commit here.",
                 ["NIST-SP-800-218:PS.1.1"], default_sev="info")  # fmt: skip


def rule_ssh(p: Policy, a: CryptoAsset):
    if a.kind != KIND_PROTOCOL or a.protocol != "SSH":
        return
    weak = (a.extra or {}).get("weak_algorithms") or []
    if weak:
        yield _f(p, "ssh-weak-algorithm", a,
                 f"SSH server offers {', '.join(weak)}",
                 f"{a.name} offers algorithms with known weaknesses (SHA-1, small DH groups, CBC, RC4, 3DES, MD5, "
                 "DSA). A client that prefers them, or an attacker in the middle, can push the session down to them.",
                 "Remove them from KexAlgorithms / HostKeyAlgorithms / Ciphers / MACs in sshd_config.",
                 ["NIST-SP-800-131A", "PCI-DSS-4.0:12.3.3"], default_sev="high")  # fmt: skip


def rule_ike(p: Policy, a: CryptoAsset):
    """IKEv2 gateways that accept weak Diffie-Hellman groups, ciphers or hashes."""
    if a.kind != KIND_PROTOCOL or a.protocol != "IKEv2":
        return
    weak = (a.extra or {}).get("weak_algorithms") or []
    if weak:
        yield _f(p, "ike-weak-algorithm", a,
                 f"VPN gateway accepts {', '.join(weak)}",
                 f"{a.name} answered IKE_SA_INIT offers made only of weak transforms by accepting "
                 f"{', '.join(weak)}. DH groups 1, 2 and 5 (768 to 1536 bits) are below the 2048-bit minimum and "
                 "within reach of precomputation; NIST disallows the FIPS 186-type parameters of groups 22, 23 and 24 "
                 "(modp1024s160, modp2048s224, modp2048s256), and the joint statement of 30 December 2026 says to "
                 "mitigate them immediately; DES and 3DES, MD5 and SHA-1 are deprecated for IKE (RFC 8247). "
                 "A client or an attacker in the middle that offers only these gets them.",
                 "Remove them from the gateway's IKE proposals: keep AES-GCM or AES-CBC with SHA-2, and DH groups "
                 "20 (P-384), 21 (P-521) or 14 to 18 (2048-bit MODP and larger), with ML-KEM added (RFC 9370) where "
                 "the gateway supports it. NIST disallows group 19 (P-256) after 2027, and group 31 (Curve25519) is "
                 "the same size. Then re-check that every client still connects.",
                 ["NIST-SP-800-131A", "US-PQC-STATEMENT-2026", "PCI-DSS-4.0:4.2.1"], default_sev="high")  # fmt: skip


def rule_ike_pq_extensions(p: Policy, a: CryptoAsset):
    """IKEv2 gateways without the two extensions that carry post-quantum keys and signatures."""
    if a.kind != KIND_PROTOCOL or a.protocol != "IKEv2":
        return
    ike = (a.extra or {}).get("ike") or {}
    missing = [label for key, label in (("intermediate", "IKE_INTERMEDIATE (RFC 9242)"),
                                        ("fragmentation", "IKE fragmentation (RFC 7383)"))
               if ike.get(key) is False]  # fmt: skip
    if not missing:
        return
    yield _f(p, "ike-pq-extensions-missing", a,
             f"VPN gateway does not support {' or '.join(missing)}",
             f"{a.name} did not agree to {' or '.join(missing)} in IKE_SA_INIT. ML-KEM key shares (RFC 9370) are "
             "sent in IKE_INTERMEDIATE exchanges, and ML-DSA certificates and signatures make IKE_AUTH larger than "
             "one packet, which only IKE fragmentation carries without IP fragments that firewalls and NAT often "
             "drop. Without them the gateway cannot move to post-quantum IKE, whatever its proposals say.",
             "Upgrade the gateway to a release that supports both (strongSwan 5.9.6+ has IKE_INTERMEDIATE and "
             "fragmentation; on other gateways check the vendor's RFC 9242 / RFC 7383 support) and enable "
             "fragmentation (strongSwan `fragmentation = yes`, the default).",
             ["NIST-IR-8547"], default_sev="info")  # fmt: skip


def rule_openvpn(p: Policy, a: CryptoAsset):
    """OpenVPN configurations with weak data channel ciphers, MD5, TLS 1.0/1.1, compression or static-key mode."""
    if a.kind != KIND_PROTOCOL or a.protocol != "OpenVPN":
        return
    weak = ((a.extra or {}).get("openvpn") or {}).get("weak_settings") or []
    if weak:
        yield _f(p, "openvpn-weak-setting", a,
                 f"OpenVPN configuration uses {', '.join(w.split(' (')[0] for w in weak)}",
                 f"{a.name} ({a.location}) sets {'; '.join(weak)}. 64-bit block ciphers such as BF-CBC fall to "
                 "SWEET32, MD5 and TLS 1.0/1.1 are deprecated, compression before encryption leaks plaintext "
                 "(VORACLE), and static-key mode has no forward secrecy at all.",
                 "Use `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` (OpenVPN 2.5+ negotiates it), drop "
                 "`cipher` and `auth` overrides for MD5, set `tls-version-min 1.2` or higher, remove `comp-lzo` / "
                 "`compress` (or `allow-compression no`), and move static-key tunnels to TLS mode with "
                 "certificates.",
                 ["NIST-SP-800-131A", "PCI-DSS-4.0:4.2.1"], default_sev="high")  # fmt: skip


def rule_opcua(p: Policy, a: CryptoAsset):
    """OPC UA servers: endpoints with no security, deprecated policies, sign-in names and passwords in the clear."""
    if a.kind != KIND_PROTOCOL or a.protocol != "OPC UA":
        return
    o = (a.extra or {}).get("opcua") or {}
    ctl = ["IEC-62443-3-3", "NIST-SP-800-82"]
    if o.get("no_security"):
        anon = " and lets anonymous users in on it" if o.get("anonymous_without_security") else ""
        yield _f(p, "opcua-no-security", a,
                 f"OPC UA server accepts sessions with no security{' and no sign-in' if anon else ''}",
                 f"{a.name} offers an endpoint with security mode None{anon}. Anyone who can reach the port can "
                 "read and, where the address space allows it, write values with nothing signed or encrypted, and "
                 "an attacker in the path can change what a client reads or writes.",
                 "Remove the None endpoint from the server's configuration (keep it only on a separate discovery "
                 "server if clients need it to find the secure endpoints), require SignAndEncrypt, and turn off "
                 "anonymous sign-in on endpoints that can write.",
                 ctl + ["PCI-DSS-4.0:4.2.1"], default_sev="high")  # fmt: skip
    dep = o.get("deprecated_policies") or []
    if dep:
        yield _f(p, "opcua-deprecated-policy", a,
                 f"OPC UA server offers deprecated {', '.join(dep)}",
                 f"{a.name} offers {', '.join(dep)}. OPC 10000-7 deprecates both: Basic128Rsa15 uses RSA PKCS#1 "
                 "v1.5 encryption (open to padding-oracle attacks) and SHA-1, Basic256 uses SHA-1 signatures. A "
                 "client that still offers them, or an attacker in the middle, can push the channel down to them.",
                 "Remove them from the server's security policies and keep Basic256Sha256, Aes128_Sha256_RsaOaep, "
                 "Aes256_Sha256_RsaPss or an ECC policy. Update clients that cannot connect without them.",
                 ctl + ["NIST-SP-800-131A"], default_sev="high")  # fmt: skip
    clear = o.get("cleartext_sign_in") or []
    if clear:
        what = "user names and passwords" if "UserName" in clear else "issued tokens"
        yield _f(p, "opcua-cleartext-sign-in", a,
                 f"OPC UA server takes {what} with no encryption",
                 f"{a.name} accepts {', '.join(clear)} sign-in on an endpoint with no security, and the token "
                 f"policy does not encrypt it either, so {what} cross the network in the clear.",
                 "Give the UserName token policy its own security policy (for example Basic256Sha256) so the "
                 "password is encrypted to the server's certificate, or accept sign-in only on SignAndEncrypt "
                 "endpoints. Change any password that was used on this endpoint.",
                 ctl + ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:8.3.2"], default_sev="high")  # fmt: skip


def rule_ssh_key_policy(p: Policy, a: CryptoAsset):
    """A GitLab instance whose SSH key restrictions still let users add DSA keys or short RSA keys."""
    if a.kind != KIND_PROTOCOL or a.protocol != "SSH key policy":
        return
    rules = (a.extra or {}).get("ssh_key_restrictions") or {}
    weak = []
    if rules.get("DSA") not in (None, -1):
        weak.append("DSA keys")
    rsa = rules.get("RSA")
    if rsa is not None and rsa != -1 and rsa < 2048:
        weak.append("RSA keys of any size" if rsa == 0 else f"RSA keys from {rsa} bits")
    if weak:
        yield _f(p, "ssh-key-policy-weak", a,
                 f"{a.name} lets users add {' and '.join(weak)}",
                 f"The instance's SSH key restrictions allow {', '.join(weak)}. DSA is limited to 1024 bits and "
                 "disallowed by NIST SP 800-131A; RSA under 2048 bits is below the strong-cryptography minimum. "
                 "A user can still add such a key and use it to reach repositories.",
                 "In Admin > Settings > General > Visibility and access controls, set DSA to Forbidden and RSA to "
                 "at least 3072 bits (or Forbidden once everyone has Ed25519 or a hybrid post-quantum key), then "
                 "list the keys already added that break the new rule: the existing keys stay until removed.",
                 ["NIST-SP-800-131A", "PCI-DSS-4.0:8.3.2"], default_sev="medium")  # fmt: skip


def rule_ssh_host_key(p: Policy, a: CryptoAsset):
    """Server authentication: forgeable once a CRQC exists unless the server has a hybrid post-quantum host key."""
    if a.kind != KIND_PROTOCOL or a.protocol != "SSH" or "host_key" not in (a.extra or {}):
        return
    hk = a.extra["host_key"]
    offered = (a.extra.get("ssh") or {}).get("host_key_algorithms") or []
    current = [x for x in hk.get("pq_offered") or [] if x not in (hk.get("experimental") or [])]
    if not offered or current:
        return
    if hk.get("experimental"):
        yield _f(p, "ssh-experimental-pq-key", a,
                 f"SSH server offers only the experimental {hk['experimental'][0]} host key",
                 f"{a.name} has a hybrid ML-DSA-44 + Ed25519 host key in the experimental format of OpenSSH 10.4 "
                 "and 10.5. OpenSSH 10.6 and later clients do not accept it, so they fall back to a classical host "
                 "key or fail.",
                 "Upgrade sshd to OpenSSH 10.6 or later, generate a new host key with `ssh-keygen -t mldsa44-ed25519`, "
                 "and remove the old one from HostKey and from clients' known_hosts.",
                 ["NIST-IR-8547"], default_sev="medium")  # fmt: skip
    yield _f(p, "quantum-vulnerable-host-key", a,
             f"SSH server {a.name} has no post-quantum host key",
             f"{a.name} offers only classical host key algorithms ({', '.join(offered[:4])}"
             f"{', ...' if len(offered) > 4 else ''}). Recorded traffic is protected by the key exchange, but a "
             "quantum computer could forge this server's signature and impersonate it.",
             "On OpenSSH 10.6 or later, generate an ssh-mldsa44-ed25519 host key (`ssh-keygen -t mldsa44-ed25519 -f "
             "/etc/ssh/ssh_host_mldsa44_ed25519_key`), add it as a HostKey, and keep the classical key for older "
             "clients.",
             ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="low")  # fmt: skip


def rule_ssh_experimental_key(p: Policy, a: CryptoAsset):
    """A hybrid SSH key or certificate in the pre-10.6 experimental format: newer OpenSSH and GitLab reject it."""
    if a.kind not in (KIND_KEY, KIND_CERTIFICATE) or not (a.extra or {}).get("ssh_experimental_format"):
        return
    ktype = a.extra.get("ssh_key_type") or "ssh-mldsa44-ed25519@openssh.com"
    yield _f(p, "ssh-experimental-pq-key", a,
             f"SSH key in the experimental {ktype} format",
             f"{a.name} is a hybrid ML-DSA-44 + Ed25519 key made by OpenSSH 10.4 or 10.5, in the experimental "
             "format. OpenSSH 10.6 and later, and GitLab, do not accept it: logins with it fail or fall back to "
             "another key.",
             "Generate a new key with `ssh-keygen -t mldsa44-ed25519` from OpenSSH 10.6 or later, install it where "
             "this one is authorized, and remove this one (re-sign certificates with the new key).",
             ["NIST-IR-8547"], default_sev="medium")  # fmt: skip


def rule_tls(p: Policy, a: CryptoAsset):
    """TLS, and DTLS (TLS over UDP), which follows the same rules one version number apart."""
    if a.kind != KIND_PROTOCOL or (a.protocol or "TLS") not in ("TLS", "DTLS"):
        return
    dtls = a.protocol == "DTLS"
    weak_versions = set(a.weak_versions_accepted) | (
        {a.protocol_version} if a.protocol_version in WEAK_TLS_VERSIONS else set()
    )
    if weak_versions:
        yield _f(p, "tls-weak-protocol", a,
                 f"Endpoint accepts {', '.join(sorted(weak_versions))}",
                 f"{a.name} negotiates deprecated protocol versions.",
                 "Disable everything below DTLS 1.2 in the service's DTLS settings." if dtls else
                 (a.extra or {}).get("version_fix")
                 or "Disable everything below TLS 1.2 on the server / load balancer.",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"], default_sev="high")  # fmt: skip
    not_tested = (a.extra or {}).get("versions_not_tested") or []
    if not_tested:
        yield _f(p, "tls-versions-not-tested", a,
                 f"{', '.join(not_tested)} not tested",
                 f"The OpenSSL on the scanning host will not offer {', '.join(not_tested)}, so keycensus could not "
                 f"ask {a.name} whether it still accepts them. This is not evidence that it refuses them.",
                 "Run the scan from a host whose OpenSSL can offer old versions (for example an image with "
                 "`MinProtocol = TLSv1` and `@SECLEVEL=0` in openssl.cnf), or test these versions another way.",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"], default_sev="info")  # fmt: skip
    weak_ciphers = [c for c in a.cipher_suites if any(m in c for m in WEAK_CIPHER_MARKERS)]
    if weak_ciphers:
        yield _f(p, "tls-weak-cipher", a,
                 f"Weak cipher suite(s): {', '.join(weak_ciphers)}",
                 f"{a.name} negotiated or offers weak cipher suites.",
                 "Restrict to AEAD suites (AES-GCM, ChaCha20-Poly1305) with ECDHE key exchange.",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"], default_sev="high")  # fmt: skip
    if dtls and a.protocol_version == "DTLSv1.2" and (a.extra or {}).get("client_offered_tls13", True):
        yield _f(p, "tls13-not-offered", a,
                 "Endpoint does not offer DTLS 1.3",
                 f"{a.name} answered a client that offered DTLS 1.3 with DTLS 1.2. Hybrid post-quantum key exchange "
                 "(X25519MLKEM768) exists only in DTLS 1.3 (RFC 9147), so this service cannot move to it until it "
                 "supports 1.3.",
                 "Move the service to a DTLS library with DTLS 1.3: OpenSSL 4.1 or later, wolfSSL 5.x, or the "
                 "vendor's release that adds it (VoIP gateways, VPN concentrators and IoT stacks each have their "
                 "own). Keep DTLS 1.2 for older clients, then offer X25519MLKEM768.",
                 ["PCI-DSS-4.0:4.2.1", "NIST-IR-8547"], default_sev="info")  # fmt: skip
    if a.protocol_version == "TLSv1.2" and (a.extra or {}).get("client_offered_tls13", True):
        yield _f(p, "tls13-not-offered", a,
                 "Endpoint does not offer TLS 1.3",
                 f"{a.name} answered a client that offered TLS 1.3 with TLS 1.2. Hybrid post-quantum key exchange "
                 "(X25519MLKEM768) exists only in TLS 1.3, so this endpoint cannot move to it until it supports "
                 "1.3; Microsoft's quantum-safe guidance and NIST SP 800-52 Rev. 2 make TLS 1.3 the baseline.",
                 "Enable TLS 1.3 on the server, load balancer or CDN in front of it (keep 1.2 for older clients), "
                 "then offer X25519MLKEM768 where the TLS library supports it.",
                 ["PCI-DSS-4.0:4.2.1", "NIST-IR-8547"], default_sev="info")  # fmt: skip
    if a.cipher_suites and not any(_forward_secret(c) for c in a.cipher_suites):
        yield _f(p, "tls-no-forward-secrecy", a,
                 "Negotiated cipher suite lacks forward secrecy",
                 f"{a.name}: {', '.join(a.cipher_suites)}",
                 "Prefer ECDHE suites so a future key compromise cannot decrypt past traffic.",
                 ["PCI-DSS-4.0:4.2.1"], default_sev="low")  # fmt: skip


def _forward_secret(suite: str) -> bool:
    """OpenSSL names (ECDHE-RSA-AES128-GCM-SHA256) and IANA names (TLS_ECDHE_RSA_WITH_...). TLS 1.3 suites
    (TLS_AES_128_GCM_SHA256) name no key exchange because every TLS 1.3 key exchange is ephemeral."""
    return "ECDHE" in suite or "DHE" in suite or (suite.startswith("TLS_") and "_WITH_" not in suite)


def _where(a: CryptoAsset) -> str:
    """'3 call sites in 2 files, e.g. src/app.py:12' for code-scanning assets."""
    ex = a.extra or {}
    occ = ex.get("occurrences") or []
    if not occ:
        return a.location
    first = occ[0]
    tests = " (tests only)" if ex.get("only_in_tests") else ""
    return (
        f"{ex.get('occurrence_count', len(occ))} call site(s) in {ex.get('files', 1)} file(s){tests}, "
        f"e.g. {first['file']}:{first['line']}"
    )


def rule_weak_hash(p: Policy, a: CryptoAsset):
    if a.kind == KIND_ALGORITHM and a.algorithm in strength.BROKEN_HASHES:
        yield _f(p, "weak-hash", a, f"Code uses {a.algorithm}",
                 f"{a.name}: {_where(a)}. {strength.assess(a).note}",
                 "Use SHA-256 or SHA-3. If a use is not security-relevant (a cache key, a checksum against "
                 "accidents), mark the line with `keycensus:ignore` (in Python also pass usedforsecurity=False).",
                 ["NIST-SP-800-131A", "PCI-DSS-4.0:3.5.1", "PCI-DSS-4.0:12.3.3"])  # fmt: skip


def rule_weak_cipher_mode(p: Policy, a: CryptoAsset):
    if a.kind == KIND_ALGORITHM and (a.extra or {}).get("mode") == "ECB":
        yield _f(p, "weak-cipher-mode", a, f"{a.algorithm} in ECB mode",
                 f"{a.name}: {_where(a)}. ECB encrypts equal blocks to equal ciphertext, so patterns in the data "
                 "show through. In Java, Cipher.getInstance(\"AES\") with no mode means AES/ECB.",
                 "Use an authenticated mode: AES-GCM (or AES-GCM-SIV / ChaCha20-Poly1305), with a unique nonce.",
                 ["PCI-DSS-4.0:3.5.1", "NIST-SP-800-131A"], default_sev="high")  # fmt: skip


def rule_hardcoded_private_key(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if a.kind == KIND_KEY and ex.get("hardcoded"):
        test = (
            " It is under a test path; if it is a throwaway test key, say so in the exception."
            if ex.get("test_path")
            else ""
        )
        yield _f(p, "hardcoded-private-key", a, f"{a.display_algorithm} private key committed to source",
                 f"{ex.get('file')}:{ex.get('line')} in {ex.get('repository')} holds a private key. Anyone with read "
                 f"access to the repository, its forks, CI logs or build artefacts has it.{test}",
                 "Treat the key as compromised: revoke or rotate it, remove it from the tree and from git history, "
                 "and load the replacement from a secret store or KMS at run time.",
                 ["PCI-DSS-4.0:3.6.1", "PCI-DSS-4.0:3.7.3"], default_sev="critical")  # fmt: skip


def rule_terraform_state_private_key(p: Policy, a: CryptoAsset):
    tf = (a.extra or {}).get("terraform") or {}
    if a.kind == KIND_KEY and tf.get("secret_in_state"):
        if tf.get("from") == "plan" and tf.get("action") in ("create", "replace"):
            when = "will be there after the next apply"
        else:
            when = "is there now, and every saved plan carries a copy"
        yield _f(p, "terraform-state-private-key", a, f"{a.display_algorithm} private key kept in Terraform state",
                 f"{tf.get('address')} ({tf.get('type')}): Terraform and OpenTofu store `{tf.get('secret')}` in plain "
                 f"text in the state, and it {when}. Anyone who can read the state backend (the S3 bucket, the "
                 "Terraform Cloud workspace, a terraform.tfstate on a laptop or in CI artefacts) has the key.",
                 "Create the key where it will be used instead: a KMS or HSM key, ACM or cert-manager for "
                 "certificates, or the service's own key generation. If Terraform must make it, use an ephemeral "
                 "tls_private_key (Terraform 1.10 and later), which never reaches the state. Until then, encrypt the "
                 "state (OpenTofu 1.7 and later can encrypt it itself), limit who can read the backend, and rotate "
                 "the key when that list changes.",
                 ["PCI-DSS-4.0:3.6.1", "PCI-DSS-4.0:3.5.1"], default_sev="high")  # fmt: skip


def rule_keystore_weak_protection(p: Policy, a: CryptoAsset):
    reasons = (a.extra or {}).get("keystore_weak_protection") or []
    if reasons and a.kind == KIND_KEY:
        yield _f(p, "keystore-weak-protection", a, "Keystore protection is weak",
                 f"{a.name}: {'; '.join(reasons)}.",
                 "Convert to PKCS#12 with AES-256 and HMAC-SHA-256 (keytool -importkeystore -deststoretype pkcs12, "
                 "or openssl pkcs12 -export without -legacy) and a password from a secret store.",
                 ["PCI-DSS-4.0:3.6.1", "PCI-DSS-4.0:3.7.3"])  # fmt: skip


def rule_ct_unexpected_issuer(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if a.kind == KIND_CERTIFICATE and ex.get("unexpected_issuer"):
        yield _f(p, "ct-unexpected-issuer", a, f"Public certificate from an unexpected CA: {a.issuer}",
                 f"Certificate Transparency shows a certificate for {', '.join(ex.get('dns_names') or [a.name])} "
                 f"issued by {a.issuer}, which is not in expected_issuers "
                 f"({', '.join(ex.get('expected_issuers') or [])}).",
                 "Find out who requested it. If nobody in the organisation did, have the CA revoke it and add CAA "
                 "records that name only your CAs.",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:4.2.1.1"], default_sev="high")  # fmt: skip


def rule_ldap_cleartext(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if a.kind == KIND_PROTOCOL and a.protocol == "LDAP" and ex.get("starttls_error"):
        yield _f(p, "ldap-cleartext", a, "LDAP server refuses StartTLS",
                 f"{a.name}: {ex['starttls_error']}. Simple binds to this server send passwords in the clear.",
                 "Install a server certificate (AD: an LDAPS certificate in the DC's personal store; OpenLDAP: "
                 "olcTLSCertificateFile), then require TLS (LDAP signing / channel binding, or olcSecurity tls=1).",
                 ["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"])  # fmt: skip


# What to move each plaintext protocol to, for cleartext-protocol and cleartext-credentials.
CLEARTEXT_FIX = {
    "HTTP": "Serve it over HTTPS only: redirect port 80 to HTTPS, and send Strict-Transport-Security so browsers "
            "stop trying HTTP. Certificate revocation lists and OCSP over HTTP are signed and are not counted.",
    "FTP": "Move to SFTP (over SSH) or require FTPS (`AUTH TLS` before `USER`; in vsftpd `force_local_logins_ssl` "
           "and `force_local_data_ssl`).",
    "SMTP": "Require STARTTLS before AUTH and MAIL on submission (or use port 465 with implicit TLS), and between "
            "mail servers publish MTA-STS or DANE so senders insist on it.",
    "Telnet": "Turn Telnet off and use SSH. On network devices, `transport input ssh` (or the vendor's equivalent).",
    "LDAP": "Require TLS: LDAPS on 636, or StartTLS before any bind (Active Directory: LDAP signing and channel "
            "binding; OpenLDAP: `olcSecurity: tls=1`).",
    "SNMP": "Move to SNMPv3 with authPriv (SHA-2 and AES), remove the v1/v2c communities, and allow SNMP only from "
            "the management network.",
    "DNP3": "Turn on DNP3 Secure Authentication v5 (IEEE 1815-2012, IEC 62351-5) with HMAC-SHA-256 or AES-GMAC "
            "and AES-256 key wrap, so critical requests are challenged; where the outstation and master support "
            "it, also carry DNP3 over TLS (IEC 62351-3, port 19999), which SA does not replace because SA does "
            "not encrypt. Until then, keep DNP3 on a segmented control network behind a conduit (IEC 62443-3-3).",
    "Modbus/TCP": "Modbus/TCP has no security of its own: use Modbus/TCP Security (TLS on port 802) where the "
                  "devices support it, otherwise keep Modbus on a segmented control network behind a conduit "
                  "(IEC 62443-3-3) and allow only the engineering stations that need it.",
}  # fmt: skip


def rule_cleartext(p: Policy, a: CryptoAsset):
    """Servers seen in recorded traffic speaking a protocol with no encryption, and credentials sent in clear."""
    info = (a.extra or {}).get("cleartext")
    if a.kind != KIND_PROTOCOL or not info:
        return
    proto = a.protocol or "?"
    fix = CLEARTEXT_FIX.get(proto, "Move it to the protocol's TLS form, or to a protocol that encrypts.")
    shown = "SNMP " + a.protocol_version if proto == "SNMP" and a.protocol_version else proto
    creds = info.get("sessions_with_credentials") or 0
    if creds:
        what = {"SNMP": "community strings", "HTTP": "Basic or Bearer credentials", "Telnet": "a login and "
                "password"}.get(proto, "user names and passwords")  # fmt: skip
        yield _f(p, "cleartext-credentials", a, f"{shown} credentials sent in the clear to {a.name}",
                 f"{creds} {_plural(creds, 'session')} to {a.name} carried {what} without encryption. Anyone on "
                 "the path, or with a copy of the traffic, can read and reuse them. keycensus counts these "
                 "sessions and keeps none of what was sent.",
                 fix + " Then change the credentials that crossed in the clear.",
                 ["PCI-DSS-4.0:8.3.2", "PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:2.2.7"])  # fmt: skip
    plain = info.get("sessions_in_clear") or 0
    if plain:
        extra = ""
        if info.get("sessions_upgraded_to_tls"):
            extra = f" {info['sessions_upgraded_to_tls']} other sessions moved to TLS first, so the server offers it."
        if info.get("sessions_with_writes"):
            extra += f" {info['sessions_with_writes']} of them wrote to the device."
        ot = proto in ("Modbus/TCP", "DNP3")
        if proto == "DNP3":
            title = f"DNP3 without Secure Authentication on {a.name}"
            detail = (f"{plain} {_plural(plain, 'session')} to {a.name} used DNP3 with neither Secure "
                      "Authentication nor TLS, so anyone on the path can send commands the outstation "
                      f"obeys.{extra}")  # fmt: skip
        else:
            title = f"{shown} with no encryption on {a.name}"
            detail = f"{plain} {_plural(plain, 'session')} to {a.name} used {shown} without TLS.{extra}"
        yield _f(p, "cleartext-protocol", a, title, detail, fix,
                 ["PCI-DSS-4.0:4.2.1", "NIST-SP-800-52"] + (["IEC-62443-3-3", "NIST-SP-800-82"] if ot else []),
                 default_sev="medium")  # fmt: skip


def rule_dnp3_sa(p: Policy, a: CryptoAsset):
    """DNP3 Secure Authentication on SHA-1 MACs, or on the SHA-1 or RSA-1024 update key change methods."""
    info = (a.extra or {}).get("dnp3") or {}
    if a.kind != KIND_PROTOCOL or not info.get("weak"):
        return
    weak = info["weak"]
    yield _f(p, "dnp3-sa-weak-algorithm", a, f"DNP3 Secure Authentication on {a.name} uses {weak[0]}",
             f"{a.name} authenticates DNP3 with {', '.join(weak)}. SHA-1 is deprecated for authentication by "
             "NIST SP 800-131A, the shortest truncations leave few bits for an attacker to guess, and RSA-1024 "
             "update key changes give about 80 bits of security.",
             "Configure the outstation and master for HMAC-SHA-256 truncated to 16 octets (MAC algorithm 4) or "
             "AES-GMAC (6), AES-256 key wrap, and update key change method 4 or 5 (symmetric) or 68 to 71 "
             "(asymmetric, RSA-2048 or larger).",
             ["NIST-SP-800-131A", "IEC-62443-3-3"], default_sev="medium")  # fmt: skip


def _plural(n: int, word: str) -> str:
    return word if n == 1 else word + "s"


def rule_key_reuse_on_renewal(p: Policy, a: CryptoAsset):
    cm = (a.extra or {}).get("cert_manager") or {}
    if a.kind == KIND_CERTIFICATE and cm.get("rotation_policy") == "Never":
        yield _f(p, "key-reuse-on-renewal", a, "Private key is reused at every renewal",
                 f"cert-manager Certificate {cm.get('certificate')} has privateKey.rotationPolicy: Never, so the "
                 "same key stays in use however often the certificate renews.",
                 "Set spec.privateKey.rotationPolicy: Always (the default from cert-manager 1.18).",
                 ["PCI-DSS-4.0:3.7.4", "NIST-SP-800-57"], default_sev="low")  # fmt: skip


FILE_SOURCES = {"pem", "files"}


def _key_file(a: CryptoAsset) -> bool:
    return (a.kind == KIND_KEY and a.key_type == "private-key" and a.source_type in FILE_SOURCES
            and not a.hardware_backed)  # fmt: skip


def rule_private_key_world_readable(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if _key_file(a) and ex.get("readable_by_others"):
        how = ("stored in the clear, so reading the file is enough to use it" if ex.get("in_clear")
               else "encrypted, but anyone can copy it and try passwords offline")  # fmt: skip
        yield _f(p, "private-key-world-readable", a, "Private key file is readable by every account on the host",
                 f"{a.location} has mode {ex.get('file_mode')} and every directory above it lets any account "
                 f"through. The key is {how}.",
                 f"chmod 600 {a.location} (or 640 with a group only the service is in) and chown it to the "
                 "service account. If other accounts could log in to this host, replace the key: assume a copy "
                 "exists.",
                 ["PCI-DSS-4.0:3.6.1.3", "PCI-DSS-4.0:3.6.1.2"], default_sev="high")  # fmt: skip


def rule_private_key_no_passphrase(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if not (_key_file(a) and ex.get("in_clear")):
        return
    tree = ex.get("git_worktree")
    user_key = ex.get("ssh_role") == "user-key"
    if not (tree or ex.get("under_home") or user_key):
        return  # a server key in /etc: the service has to read it unattended, and file permissions guard it
    where = f"inside the git working tree {tree}" if tree else "in a home directory"
    title = "Private key with no passphrase in a " + ("git working tree" if tree else "home directory")
    yield _f(p, "private-key-no-passphrase", a, title,
             f"{a.location} is {where} and has no passphrase. Any program running as that user can read it "
             "and use it without asking: developer tools, package install scripts, AI coding agents and the "
             "tools they call." + (" One `git add .` puts it in the repository's history." if tree else ""),
             ("Move it out of the working tree, add it to .gitignore and, if it was ever committed, replace it. "
              if tree else "")
             + "Add a passphrase (ssh-keygen -p -f FILE, or openssl pkey -aes256) and load it into an agent, "
             "or use a hardware-backed key (ssh-keygen -t ed25519-sk, a smart card, the Secure Enclave) or a "
             "key held in a vault or KMS.",
             ["PCI-DSS-4.0:3.6.1.2", "PCI-DSS-4.0:3.6.1.3"], default_sev="medium")  # fmt: skip


def _atalla_mfk(a: CryptoAsset) -> bool:
    return a.source_type == "atalla" and a.kind == KIND_KEY and "check_digits" in (a.extra or {})


def rule_hsm_mfk_mismatch(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if not _atalla_mfk(a) or ex.get("pending"):
        return
    hsm, cd = ex.get("hsm"), ex.get("check_digits")
    if ex.get("fleet_mismatch"):
        yield _f(p, "hsm-mfk-mismatch", a, "HSM holds a different MFK from the rest of its fleet",
                 f"{hsm} has MFK check digits {cd}; other units in {a.source} have "
                 f"{', '.join(ex['fleet_mismatch'])}. AKBs made on one will not open on the other, so a share of "
                 "transactions routed to the odd unit fails.",
                 "Compare each unit's MFK with the ceremony record. Reload the right MFK on the odd unit from its "
                 "key components or backup cards, under dual control, before it takes traffic again.",
                 ["PCI-DSS-4.0:3.6.1"], default_sev="critical")  # fmt: skip
    elif ex.get("matches_ceremony") is False:
        yield _f(p, "hsm-mfk-mismatch", a, "HSM's MFK does not match the ceremony record",
                 f"{hsm} has MFK check digits {cd}; the ceremony record says {ex.get('expected_check_digits')}. "
                 "Either the record is out of date after an MFK change, or the unit holds a key nobody recorded.",
                 "Find the MFK change or the load that produced these check digits in the key custodians' log. "
                 "If there is none, treat it as an incident. If there is, update expect_mfk_check.",
                 ["PCI-DSS-4.0:3.6.1"], default_sev="critical")  # fmt: skip


def rule_hsm_pending_mfk(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if a.source_type == "atalla" and ex.get("pending"):
        yield _f(p, "hsm-pending-mfk", a, "A pending MFK is loaded",
                 f"{ex.get('hsm')} holds a pending MFK with check digits {ex.get('check_digits')}. Either an MFK "
                 "change is under way, or one was started and left: a key that is loaded but unaccounted for.",
                 "Check the change record. Finish the change (translate every AKB, then promote), or have the "
                 "security administrators erase the pending MFK.",
                 ["PCI-DSS-4.0:3.6.1"], default_sev="medium")  # fmt: skip


def rule_hsm_self_test_failed(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    if _atalla_mfk(a) and str(ex.get("self_test") or "").upper() not in ("", "PASS"):
        yield _f(p, "hsm-self-test-failed", a, "HSM cryptographic self test failed",
                 f"{ex.get('hsm')} answered 9A CRYPTO with {ex.get('self_test')}.",
                 "Take the unit out of the pool and open a case with the vendor; a unit that fails its self test "
                 "must not process transactions.", ["PCI-DSS-4.0:3.6.1"], default_sev="critical")  # fmt: skip


def rule_working_key_not_reconciled(p: Policy, a: CryptoAsset):
    ex = a.extra or {}
    bad = ex.get("not_reconciled")
    if a.source_type == "atalla" and bad:
        states = "; ".join(f"{u}: {ex['reconcile'][u]['status']}" for u in bad)
        yield _f(p, "working-key-not-reconciled", a, "Stored key does not reconcile with the HSM",
                 f"The AKB for {a.name} ({ex.get('usage')}) did not give its recorded check digits "
                 f"{ex.get('check_digits')} on {states}. 'rejected' means it does not open under that unit's MFK; "
                 "'mismatch' means it opens to a different key than the one recorded.",
                 "Find which is wrong, the key database or the unit's MFK. A key that opens nowhere has to be "
                 "re-established with its partner; a unit that rejects every key is on the wrong MFK.",
                 ["PCI-DSS-4.0:3.6.1", "PCI-DSS-4.0:3.7.5"], default_sev="high")  # fmt: skip


def rule_ignore_without_reason(p: Policy, a: CryptoAsset):
    lines = (a.extra or {}).get("ignore_without_reason") or []
    if lines:
        where = ", ".join(f"{x['file']}:{x['line']}" for x in lines[:5]) + (
            f" and {len(lines) - 5} more" if len(lines) > 5 else ""
        )
        yield _f(p, "ignore-without-reason", a,
                 f"keycensus:ignore with no reason ({len(lines)} line{'s' if len(lines) != 1 else ''})",
                 f"{where} carr{'ies' if len(lines) == 1 else 'y'} a keycensus:ignore marker with no reason. The "
                 "policy asks for one, so these lines are reported as usual.",
                 "Write why after the marker (`# keycensus:ignore cache key, not security`), or fix the line.",
                 ["PCI-DSS-4.0:12.3.3"], default_sev="low")  # fmt: skip


def rule_crypto_dependency(p: Policy, a: CryptoAsset):
    """A cryptography package an application depends on: unmaintained, behind its post-quantum release, or
    offering only classical public-key algorithms."""
    if a.kind != KIND_LIBRARY or a.source_type != "dependencies":
        return
    ex = a.extra or {}
    where = ", ".join(ex.get("projects") or []) or a.location
    controls = ["PCI-DSS-4.0:12.3.4", "NIST-SP-800-218:PW.4.1"]
    if ex.get("unmaintained"):
        yield _f(p, "crypto-dependency-unmaintained", a, f"{a.name}: the package is no longer maintained",
                 f"{where} depends on {ex.get('package')} ({ex.get('does')}): {ex['unmaintained']}.",
                 "Replace the package; its successor is named above. Unmaintained cryptography gets no fixes for "
                 "new attacks and no post-quantum algorithms.",
                 controls, default_sev="medium")  # fmt: skip
    if ex.get("pq") == "upgrade":
        yield _f(p, "crypto-dependency-pq-upgrade", a,
                 f"{a.name}: post-quantum algorithms need {ex.get('package')} {ex.get('pq_from')}",
                 f"{where} uses {ex.get('package')} {ex.get('version')}. {ex.get('pq_note') or ''}".strip(),
                 f"Upgrade to {ex.get('pq_from')} or later before the code can move to ML-KEM or ML-DSA.",
                 ["NIST-IR-8547"] + controls, default_sev="info")  # fmt: skip
    elif ex.get("pq") == "none" and ex.get("public_key") and not (ex.get("unmaintained") or ex.get("pairing")):
        algs = (
            ", ".join(x for x in ex.get("algorithms") or [] if x in _CLASSICAL_PK) or "classical public-key algorithms"
        )
        yield _f(p, "crypto-dependency-quantum-vulnerable", a,
                 f"{a.name} brings only classical public-key algorithms",
                 f"{where} depends on {ex.get('package')} ({ex.get('does')}), which offers {algs} and, as far "
                 "as keycensus knows, no ML-KEM or ML-DSA in any version.",
                 "Note it in the migration plan: the code that uses it will need another library, or this one's "
                 "post-quantum release when it comes. `keycensus pqc-plan` ranks the applications.",
                 ["NIST-IR-8547"] + controls, default_sev="info")  # fmt: skip


_CLASSICAL_PK = {"RSA", "RSA-PSS", "ECDSA", "EdDSA", "Ed25519", "ECDH", "ECDH-ES", "X25519", "DH", "DSA", "ECC",
                 "ECIES"}  # fmt: skip


def rule_crypto_library(p: Policy, a: CryptoAsset):
    """A crypto library a program carries: past its end of support, or unable to offer post-quantum TLS."""
    if a.kind != KIND_LIBRARY or (a.extra or {}).get("hsm"):
        return
    ex = a.extra or {}
    where = f"the image {ex['image']} ({ex.get('file')})" if ex.get("image") else ex.get("file") or a.location
    eol = ex.get("end_of_support")
    past = bool(eol) and str(eol) < p.as_of.isoformat()
    if past and ex.get("image_in_use") is False:
        yield _f(p, "crypto-library-unused-image", a, f"Unused image carries {a.name}, past its end of support",
                 f"No container on this host uses the image {ex['image']}. Its {a.name} reached the end of upstream "
                 f"support on {eol}.",
                 f"Delete the image if you do not need it (docker image rm {ex['image']}), or pull or rebuild it "
                 "before you use it.",
                 ["PCI-DSS-4.0:12.3.4"], default_sev="low")  # fmt: skip
    elif past:
        yield _f(p, "crypto-library-end-of-support", a, f"{a.name} is past its end of support",
                 f"{a.name} in {where} reached the end of upstream support on {eol} and gets no more public "
                 "security fixes. A distribution package may still get backported fixes under the old version "
                 "number (Ubuntu, Red Hat, Debian): check its support status before treating it as unpatched.",
                 image_advice.advise(a)["do"] if ex.get("image") else
                 "Move to a supported release: OpenSSL 3.5 is supported until 2030-04-08 and also offers "
                 "post-quantum key exchange.",
                 ["PCI-DSS-4.0:12.3.4", "PCI-DSS-4.0:6.3.3"], default_sev="high")  # fmt: skip
    pq, why = ex.get("pq_hybrid"), ex.get("pq_hybrid_why") or ""
    if pq == "no":
        yield _f(p, "crypto-library-no-pq-hybrid", a, f"{a.name} cannot offer post-quantum key exchange",
                 f"{why}. TLS through {where} stays classical, so traffic recorded today can be read once a "
                 "quantum computer can break X25519 and ECDH.",
                 "Plan the upgrade: OpenSSL 3.5, Go 1.24, NSS 3.118 and later offer X25519MLKEM768 by default.",
                 ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="low")  # fmt: skip
    elif pq in ("supported", "build-dependent", "unknown"):
        yield _f(p, "crypto-library-pq-not-default", a, f"{a.name}: post-quantum key exchange is not on by default",
                 f"{why}. Check the configuration (or, for a build-dependent library, the build) before counting "
                 f"{where} as post-quantum ready.",
                 "Enable X25519MLKEM768 in the TLS group list, or confirm the build includes ML-KEM, and check a "
                 "live endpoint with the tls collector.",
                 ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="info")  # fmt: skip


def rule_hsm_no_pqc(p: Policy, a: CryptoAsset):
    """An HSM token or partition that offers no post-quantum mechanism (PKCS#11 3.2 mechanism list)."""
    ex = a.extra or {}
    if a.kind != KIND_LIBRARY or not ex.get("hsm") or ex.get("pqc_mechanisms") != []:
        return
    n = int(ex.get("quantum_vulnerable_keys") or 0)
    keys = (
        f"Its {n} RSA and elliptic-curve {_plural(n, 'key')} cannot be replaced in place."
        if n
        else ("It holds no RSA or elliptic-curve private key today.")
    )
    fw = f" on firmware {ex['firmware_version']}" if ex.get("firmware_version") else ""
    yield _f(p, "hsm-no-pqc-mechanisms", a, f"{a.name} offers no post-quantum mechanism",
             f"{ex.get('token_model') or 'The token'}{fw} lists no ML-KEM, ML-DSA, SLH-DSA, HSS or XMSS "
             f"mechanism (PKCS#11 3.2). {keys}",
             "Ask the vendor which firmware or model adds ML-KEM and ML-DSA, and whether it keeps its FIPS 140-3 "
             "validation, and plan the upgrade before the keys on it have to move (NIST disallows new use "
             "of P-256 and Ed25519 after 2027, and of RSA and P-384 after 2032).",
             ["NIST-IR-8547", "PCI-DSS-4.0:12.3.3"], default_sev="low")  # fmt: skip


RULES: dict[str, Rule] = {
    "pairing-based-crypto": rule_pairing,
    "weak-algorithm": rule_weak_algorithm,
    "weak-key-size": rule_weak_key_size,
    "deprecated-signature-hash": rule_deprecated_signature_hash,
    "rotation-overdue": rule_rotation_overdue,
    "rotation-disabled": rule_rotation_disabled,
    "no-creation-date": rule_no_creation_date,
    "cert-expiry": rule_cert_expiry,  # emits cert-expired / cert-expiring-*
    "cert-self-signed": rule_cert_self_signed,
    "cert-long-validity": rule_cert_long_validity,
    "key-exportable": rule_key_exportable,
    "key-software-backed": rule_key_software_backed,
    "key-not-active": rule_key_not_active,
    "quantum": rule_quantum,  # emits quantum-vulnerable(-encryption) / quantum-reduced
    "unknown-algorithm": rule_unknown_algorithm,
    "tls": rule_tls,  # emits tls-*
    "key-exchange": rule_key_exchange,
    "ssh": rule_ssh,  # emits ssh-weak-algorithm
    "ike": rule_ike,  # emits ike-weak-algorithm
    "ike-pq-extensions-missing": rule_ike_pq_extensions,
    "openvpn-weak-setting": rule_openvpn,
    "cleartext": rule_cleartext,  # emits cleartext-protocol / cleartext-credentials
    "dnp3-sa-weak-algorithm": rule_dnp3_sa,
    "hsm-no-pqc-mechanisms": rule_hsm_no_pqc,
    "ssh-key-policy": rule_ssh_key_policy,  # emits ssh-key-policy-weak
    "quic-key-exchange-differs": rule_quic_key_exchange_differs,
    "git-signatures": rule_git_signatures,  # emits git-signature-weak-hash / git-commits-unsigned
    "crypto-dependency": rule_crypto_dependency,  # emits crypto-dependency-*
    "opcua": rule_opcua,  # emits opcua-no-security / opcua-deprecated-policy / opcua-cleartext-sign-in
    "ssh-host-key": rule_ssh_host_key,  # emits quantum-vulnerable-host-key / ssh-experimental-pq-key
    "ssh-experimental-key": rule_ssh_experimental_key,  # emits ssh-experimental-pq-key
    "adcs-template-weak-key-size": rule_adcs_template_weak_key_size,
    "weak-hash": rule_weak_hash,
    "weak-cipher-mode": rule_weak_cipher_mode,
    "hardcoded-private-key": rule_hardcoded_private_key,
    "terraform-state-private-key": rule_terraform_state_private_key,
    "keystore-weak-protection": rule_keystore_weak_protection,
    "ct-unexpected-issuer": rule_ct_unexpected_issuer,
    "ldap-cleartext": rule_ldap_cleartext,
    "key-reuse-on-renewal": rule_key_reuse_on_renewal,
    "private-key-world-readable": rule_private_key_world_readable,
    "private-key-no-passphrase": rule_private_key_no_passphrase,
    "hsm-mfk-mismatch": rule_hsm_mfk_mismatch,
    "hsm-pending-mfk": rule_hsm_pending_mfk,
    "hsm-self-test-failed": rule_hsm_self_test_failed,
    "working-key-not-reconciled": rule_working_key_not_reconciled,
    "ignore-without-reason": rule_ignore_without_reason,
    "crypto-library": rule_crypto_library,
}


def public_halves(assets: Iterable[CryptoAsset]) -> set[str]:
    """Ids of public keys that are the public half of a private key in the same source: by name (HSMs, KMS),
    or by SSH fingerprint for an id_rsa.pub / ssh_host_*_key.pub next to its private key. known_hosts and
    authorized_keys entries are trust records elsewhere, so they stay."""
    assets = list(assets)
    names = {(a.source, a.name) for a in assets if a.key_type == "private-key"}
    fps = {(a.source, (a.extra or {}).get("ssh_fingerprint")) for a in assets
           if a.key_type == "private-key" and (a.extra or {}).get("ssh_fingerprint")}  # fmt: skip
    out = set()
    for a in assets:
        if a.kind != KIND_KEY or a.key_type != "public-key":
            continue
        ex = a.extra or {}
        if (a.source, a.name) in names or (
            ex.get("ssh_role") in ("host-key", "user-key") and (a.source, ex.get("ssh_fingerprint")) in fps
        ):
            out.add(a.id)
    return out


# NIST SSDF tasks NCCoE SP 1800-38B (preliminary draft, section 3.2.1) maps code discovery to
_SSDF_CODE = ["NIST-SP-800-218:PW.7.2", "NIST-SP-800-218:RV.1.2"]


def _add_ssdf(findings: list[Finding], assets: list[CryptoAsset]) -> None:
    """Findings on what the code source found (call sites, hard-coded keys) also cite the SSDF tasks."""
    code = {a.id for a in assets if a.source_type == "code"}
    for f in findings:
        if f.asset_id in code:
            f.controls = f.controls + [c for c in _SSDF_CODE if c not in f.controls]


def evaluate(assets: Iterable[CryptoAsset], policy: Policy, today: date | None = None) -> list[Finding]:
    """Every finding the pack produces for these assets, as of `today` (the scan date; default: now)."""
    assets = list(assets)
    if today is not None:
        policy.as_of = today
    skip = public_halves(assets)  # the public half of a key pair is the same key: don't report it twice
    findings: list[Finding] = []
    for asset in assets:
        if asset.id in skip:
            continue
        for rule in RULES.values():
            for finding in rule(policy, asset):
                kept = policy.finalize(finding, asset)
                if kept is not None:
                    findings.append(kept)
    from .chrome_p256 import findings as chrome_p256_findings  # noqa: PLC0415 (cross-asset: needs every cert)

    findings += chrome_p256_findings(assets, policy, skip)
    from .copies import findings as copy_findings  # noqa: PLC0415 (cross-asset: needs every key)

    findings += copy_findings(assets, policy, skip)
    from .cnsa import findings as cnsa_findings  # noqa: PLC0415 (categories can come from applications later)

    findings += cnsa_findings(assets, policy, skip)
    _add_ssdf(findings, assets)
    from .fix_owner import annotate  # noqa: PLC0415

    annotate(findings, assets)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (f.fix_owner != "you", order.get(f.severity, 9), f.source, f.asset_name))
    return findings


def rule_catalogue(policy: Policy | None = None) -> list[dict[str, str]]:
    """Human list of every rule id, for `keycensus rules` and the docs."""
    p = policy or Policy.default()
    return [{"rule": rid, "severity": p.severity(rid), "enabled": str(p.in_effect(rid)).lower()} for rid in p.rules]
