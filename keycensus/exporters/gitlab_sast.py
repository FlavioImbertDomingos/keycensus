"""GitLab SAST report (security report schema 15.0.7): code findings in the merge request security widget.

    keycensus scan -c .keycensus.yml -o out -f gitlab-sast     # writes out/gl-sast-report.json

GitLab reads this file from a job's `artifacts:reports:sast` and shows each vulnerability on the merge request
and in the project's vulnerability report, as GitHub code scanning does with SARIF. Only findings that live in
the repository go in: a crypto call or a hard-coded key found by the `code` collector (one vulnerability per
call site, so each shows at its own line) and a key or certificate file found by `pem` or `files` under the
directory keycensus ran in. Findings on keys in an HSM, a KMS or Vault have no file in the repository and stay
in the other outputs. Paths are relative to the scan directory, which must be the repository root, as GitLab
expects.

Each vulnerability's id is derived from the rule, the asset and the location, so it is the same on every run.
The primary identifier is the KeyCensus rule; a CWE is added where one fits. Schema 15.0.7 is accepted by
GitLab 15.4 and later.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from .. import __version__
from ..model import Inventory, utcnow

SCHEMA_VERSION = "15.0.7"
SCHEMA_URL = ("https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/"
              f"v{SCHEMA_VERSION}/dist/sast-report-format.json")  # fmt: skip
RULES_URL = "https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md"
SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
CWE = {
    "weak-algorithm": ("327", "Use of a Broken or Risky Cryptographic Algorithm"),
    "weak-hash": ("328", "Use of Weak Hash"),
    "weak-cipher-mode": ("327", "Use of a Broken or Risky Cryptographic Algorithm"),
    "weak-key-size": ("326", "Inadequate Encryption Strength"),
    "deprecated-signature-hash": ("328", "Use of Weak Hash"),
    "hardcoded-private-key": ("321", "Use of Hard-coded Cryptographic Key"),
    "terraform-state-private-key": ("312", "Cleartext Storage of Sensitive Information"),
    "keystore-weak-protection": ("522", "Insufficiently Protected Credentials"),
    "private-key-world-readable": ("732", "Incorrect Permission Assignment for Critical Resource"),
    "private-key-no-passphrase": ("312", "Cleartext Storage of Sensitive Information"),
    "quantum-vulnerable": ("327", "Use of a Broken or Risky Cryptographic Algorithm"),
    "quantum-vulnerable-encryption": ("327", "Use of a Broken or Risky Cryptographic Algorithm"),
}
MAX_SITES = 100  # call sites per finding; the rest are in the other outputs
_NS = uuid.UUID("0b1d2c5e-6a4f-4c3e-9f1a-7e2d8b5c4a10")
_FILE_SOURCES = {"pem", "files"}


def _relative(path: Path, base: Path) -> str | None:
    try:
        return path.resolve().relative_to(base).as_posix()
    except ValueError:
        return None


def _sites(a, base: Path) -> list[tuple[str, int | None]]:
    """(file relative to the scan directory, line) for every place in the repository the asset is."""
    extra = a.extra or {}
    out: list[tuple[str, int | None]] = []
    repo = extra.get("repository")
    if a.source_type == "code" and repo:
        rows = ([{"file": extra["file"], "line": extra.get("line")}] if extra.get("file") else []) + list(
            extra.get("occurrences") or []
        )
        for o in rows:
            if o.get("file") and not o.get("test"):
                rel = _relative(Path(repo) / o["file"], base)
                if rel and (rel, o.get("line")) not in out:
                    out.append((rel, o.get("line")))
    elif a.source_type in _FILE_SOURCES and a.location:
        p = Path(str(a.location).split("#", 1)[0])
        rel = _relative(p, base) if p.is_absolute() else None
        if rel:
            out.append((rel, None))
    return out[:MAX_SITES]


def _identifiers(rule_id: str) -> list[dict[str, str]]:
    ids = [{"type": "keycensus_rule", "name": f"KeyCensus rule {rule_id}", "value": rule_id, "url": RULES_URL}]
    if rule_id in CWE:
        num, title = CWE[rule_id]
        ids.append({"type": "cwe", "name": f"CWE-{num}: {title}", "value": num,
                    "url": f"https://cwe.mitre.org/data/definitions/{num}.html"})  # fmt: skip
    return ids


def _time(dt) -> str:
    return (dt or utcnow()).strftime("%Y-%m-%dT%H:%M:%S")


def render(inv: Inventory, cwd: str | Path | None = None) -> str:
    base = Path(cwd or Path.cwd()).resolve()
    assets = {a.id: a for a in inv.assets}
    vulns: list[dict[str, Any]] = []
    primary: dict[str, dict[str, str]] = {}
    for f in inv.findings:
        a = assets.get(f.asset_id)
        if not a:
            continue
        for file, line in _sites(a, base):
            ids = _identifiers(f.rule_id)
            primary.setdefault(f.rule_id, ids[0])
            location: dict[str, Any] = {"file": file}
            if line:
                location.update(start_line=int(line), end_line=int(line))
            details = f"{f.title}: {f.detail}" if f.detail else f.title
            if f.controls:
                details += f"\n\nControls: {', '.join(f.controls)}."
            vulns.append({
                "id": str(uuid.uuid5(_NS, f"{f.rule_id}|{f.asset_id}|{file}|{line or 0}")),
                "name": f.title[:255],
                "description": details[:15000],
                "severity": SEVERITY.get(f.severity, "Unknown"),
                "solution": (f.remediation or "")[:7000] or None,
                "identifiers": ids,
                "location": location,
            })  # fmt: skip
    for v in vulns:
        if v["solution"] is None:
            del v["solution"]
    tool = {"id": "keycensus", "name": "KeyCensus", "version": __version__,
            "url": "https://github.com/FlavioImbertDomingos/keycensus", "vendor": {"name": "KeyCensus"}}  # fmt: skip
    report = {
        "$schema": SCHEMA_URL,
        "version": SCHEMA_VERSION,
        "scan": {
            "analyzer": tool,
            "scanner": tool,
            "type": "sast",
            "start_time": _time(inv.generated_at),
            "end_time": _time(inv.generated_at),
            "status": "failure" if inv.status == "failed" else "success",
            "primary_identifiers": list(primary.values()),
        },
        "vulnerabilities": vulns,
    }
    return json.dumps(report, indent=2)
