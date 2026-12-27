"""SARIF 2.1.0: findings for GitHub code scanning and any other SARIF viewer.

One rule per finding type, one result per finding. A finding on something in a file (a hard-coded key or a
weak call site found by the `code` collector, a key or certificate file found by `pem` or `files`) gets a
physical location: the file, and the line where the collector knows it. Paths under the directory keycensus
ran in are written relative to it, which is what GitHub code scanning expects when the scan runs from the
repository root; other paths are absolute `file://` URIs. Findings on keys in an HSM, a KMS or Vault have no
file, so they get a logical location (source and native id) instead.

Each result carries a partial fingerprint built from the rule and the asset id, so GitHub keeps one alert per
finding across runs.

The log also follows the common output format NCCoE proposes for cryptographic discovery tools (NIST SP
1800-38B, preliminary draft, Tables 7 to 10), so it can be merged with other tools' results: the tool has a
version, informationUri and downloadUri; each rule has a fullDescription (from the rule table in
docs/POLICY.md) and a helpUri; each result names its message string (`message.id`) and gives its
arguments: {0} the algorithm by its OID name (rsaEncryption, id-ecPublicKey …), {1} a unique identifier
for the asset (the certificate's or public key's SHA-256 where there is one), {2} what the finding says.
`message.text` stays, for viewers that only read text.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import __version__
from ..analysis.rule_text import describe
from ..model import Inventory, iso

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/FlavioImbertDomingos/keycensus"
HELP_URI = "https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md#rules"
MESSAGE = {"default": {"text": "{2} (algorithm: {0}; asset: {1})"}}
# The OID names (RFC 5280, RFC 8410, RFC 3279, FIPS 203/204 OIDs) NCCoE's placeholder {0} uses, e.g. rsaEncryption
OID_NAMES = {"RSA": "rsaEncryption", "EC": "id-ecPublicKey", "ECDSA": "id-ecPublicKey", "DSA": "id-dsa",
             "DH": "dhpublicnumber", "Ed25519": "id-Ed25519", "Ed448": "id-Ed448", "X25519": "id-X25519",
             "X448": "id-X448"}  # fmt: skip
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub: > 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low; 0 or absent means no security severity
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
_CODE = "code"
_FILE_SOURCES = {"pem", "files"}


def _uri(path: Path, cwd: Path) -> str:
    try:
        return path.resolve().relative_to(cwd).as_posix()
    except ValueError:
        return path.resolve().as_uri()


def _physical(path: Path, line: int | None, cwd: Path) -> dict[str, Any]:
    loc: dict[str, Any] = {"artifactLocation": {"uri": _uri(path, cwd)}}
    if line:
        loc["region"] = {"startLine": int(line)}
    return {"physicalLocation": loc}


def _locations(a, cwd: Path) -> list[dict[str, Any]]:
    """Physical locations for what lives in a file; a logical location for everything else."""
    out: list[dict[str, Any]] = []
    extra = a.extra or {}
    repo = extra.get("repository")
    if a.source_type == _CODE and repo:
        if extra.get("file"):
            out.append(_physical(Path(repo) / extra["file"], extra.get("line"), cwd))
        for o in extra.get("occurrences") or []:
            if o.get("file"):
                out.append(_physical(Path(repo) / o["file"], o.get("line"), cwd))
    elif a.source_type in _FILE_SOURCES and a.location:
        p = Path(str(a.location).split("#", 1)[0])
        if p.is_absolute():
            out.append(_physical(p, None, cwd))
    logical = {"name": a.name, "fullyQualifiedName": f"{a.source}/{a.native_id}", "kind": "resource"}
    if out:
        out[0]["logicalLocations"] = [logical]
        return out[:1000]
    return [{"logicalLocations": [logical]}]


def algorithm_name(a) -> str:
    """Placeholder {0}: the algorithm by its OID name, or the negotiated group for a protocol."""
    if a is None:
        return "unknown"
    if a.kind == "protocol" and a.key_exchange:
        return str(a.key_exchange)
    alg = a.algorithm or ""
    if alg == "ML-DSA" and a.key_size:
        return f"id-ml-dsa-{a.key_size}"
    if alg == "ML-KEM" and a.key_size:
        return f"id-alg-ml-kem-{a.key_size}"
    name = OID_NAMES.get(alg, alg or "unknown")
    return f"{name} ({a.curve})" if name == "id-ecPublicKey" and a.curve else name


def asset_identifier(a, fallback: str) -> str:
    """Placeholder {1}: a fingerprint where there is one, otherwise where the asset lives (source/native id)."""
    if a is None:
        return fallback
    ex = a.extra or {}
    for fp in (a.fingerprint_sha256, a.public_key_sha256):  # the certificate, or the key's public half (SPKI)
        if fp:
            return str(fp) if ":" in str(fp) else f"sha256:{fp}"
    if ex.get("ssh_fingerprint"):
        return str(ex["ssh_fingerprint"])  # already SHA256:...
    if ex.get("pgp_fingerprint"):
        return f"openpgp:{ex['pgp_fingerprint']}"
    return f"{a.source}/{a.native_id}"


def _rule(rule_id: str, findings: list, sources: set[str]) -> dict[str, Any]:
    first = findings[0]
    worst = min((f.severity for f in findings), key=lambda s: list(LEVEL).index(s) if s in LEVEL else 9)
    tags = ["security", "cryptography"] + sorted({c for f in findings for c in f.controls})
    props: dict[str, Any] = {"tags": tags[:20], "precision": "medium" if sources == {_CODE} else "high"}
    if worst in SECURITY_SEVERITY:
        props["security-severity"] = SECURITY_SEVERITY[worst]
    desc = describe(rule_id)
    full = {"text": desc["text"], "markdown": desc["markdown"]} if desc else {"text": first.title}
    return {
        "id": rule_id,
        "name": "".join(w.capitalize() for w in rule_id.split("-")),
        "shortDescription": {"text": first.title[:1024]},
        "fullDescription": full,
        "messageStrings": MESSAGE,
        "helpUri": HELP_URI,
        "help": {"text": first.remediation or first.title},
        "defaultConfiguration": {"level": LEVEL.get(worst, "warning")},
        "properties": props,
    }


def render(inv: Inventory, cwd: str | Path | None = None) -> str:
    base = Path(cwd or Path.cwd()).resolve()
    assets = {a.id: a for a in inv.assets}
    by_rule: dict[str, list] = {}
    for f in inv.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    rule_ids = sorted(by_rule)
    rules = [
        _rule(r, by_rule[r], {assets[f.asset_id].source_type for f in by_rule[r] if f.asset_id in assets})
        for r in rule_ids
    ]
    index = {r: i for i, r in enumerate(rule_ids)}
    results = []
    for f in inv.findings:
        a = assets.get(f.asset_id)
        locs = _locations(a, base) if a else [{"logicalLocations": [{"name": f.asset_name, "kind": "resource"}]}]
        fp = hashlib.sha256(f"{f.rule_id}|{f.asset_id}".encode()).hexdigest()[:32]
        props: dict[str, Any] = {"severity": f.severity, "asset_id": f.asset_id, "source": f.source,
                                 "verified": f.verified}  # fmt: skip
        if f.controls:
            props["controls"] = f.controls
        if f.policy:
            props["policy"] = f.policy
        if f.status:
            props["status"] = f.status
        if f.due:
            props["due"] = f.due
        extra_result: dict[str, Any] = {}
        if f.status == "accepted" and f.exception:  # accepted, not fixed: code scanning shows it as dismissed
            ex = f.exception
            extra_result["suppressions"] = [{
                "kind": "external", "status": "accepted",
                "justification": f"{ex['id']}: {ex['reason']} (approved by {', '.join(ex['approved_by'])}; "
                                 f"expires {ex['expires'][:10]})",
            }]  # fmt: skip
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": LEVEL.get(f.severity, "warning"),
            "message": {
                "text": f"{f.title}: {f.detail}" if f.detail else f.title,
                "id": "default",
                "arguments": [algorithm_name(a), asset_identifier(a, f.asset_name), f.title],
            },
            "locations": locs,
            "partialFingerprints": {"keycensusFinding/v1": fp},
            "properties": props,
            **extra_result,
        })  # fmt: skip
    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "keycensus", "version": __version__, "semanticVersion": __version__,
                                "informationUri": INFO_URI,
                                "downloadUri": f"https://pypi.org/project/keycensus/{__version__}/",
                                "rules": rules}},
            # one category for every scan: a new policy version must not open a second set of alerts
            "automationDetails": {"id": "keycensus/"},
            "results": results,
            "properties": {"scan_status": inv.status, "generated_at": iso(inv.generated_at),
                           "policy": (inv.policy_pack or {}).get("ref") or inv.policy_name},
        }],
    }  # fmt: skip
    return json.dumps(log, indent=2)
