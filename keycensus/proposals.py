"""Fix proposals: what a person could change to clear a finding, written down for them. keycensus never makes the
change. It is read-only toward every system it scans.

    proposals:
      enabled: true                          # false (the default) refuses every proposal
      queue: /var/lib/keycensus/proposals    # one JSON file per proposal
      expires_hours: 168
      aws-kms-enable-rotation:
        rotation_period_days: 365

A proposal comes from a finding in inventory.json (a rule and an asset), through `keycensus proposals propose`
or the MCP `propose_fix` tool. keycensus picks the fix from the finding's rule and the target from the asset's
structured fields (an AWS key ARN, a cert-manager Certificate's namespace and name). No text an agent writes
and no text copied from a scanned system (a subject, a label, a description) becomes part of a proposal. The
proposal holds the commands a person would run, with their own credentials, and the command that shows the
change took. keycensus holds no credentials that could make it, and has no command that runs it.

Every proposal goes to the audit log, when one is configured.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_ARN = re.compile(r"^arn:aws[\w-]*:kms:([a-z0-9-]+):(\d{12}):key/((?:mrk-)?[0-9a-f-]{32,36})$")
_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
_ID = re.compile(r"^[0-9a-f]{16}$")


class ProposalError(RuntimeError):
    """A proposal refused: no such finding, no fix keycensus knows for it, or proposals turned off."""


def now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class Fix:
    name: str
    title: str
    rules: tuple[str, ...]  # findings it clears
    target: Callable[[dict], dict | None]  # the asset's structured fields -> the target, or None
    steps: Callable[[dict, dict], dict]  # (target, config) -> what to change, the commands, the check
    kind: str  # what the target is, for the refusal text


def _kms_target(a: dict) -> dict | None:
    ex = a.get("extra") or {}
    m = _ARN.match(str(a.get("native_id") or ""))
    if (a.get("source_type") != "aws-kms" or not m or a.get("kind") != "key" or ex.get("key_manager") != "CUSTOMER"
            or ex.get("key_spec") != "SYMMETRIC_DEFAULT" or ex.get("origin") != "AWS_KMS"):  # fmt: skip
        return None
    return {"arn": m.group(0), "region": m.group(1), "account": m.group(2), "key_id": m.group(3)}


def _kms_steps(t: dict, cfg: dict) -> dict:
    period = int(cfg.get("rotation_period_days") or 365)
    arn, region = shlex.quote(t["arn"]), shlex.quote(t["region"])
    return {
        "change": f"Turn on automatic rotation of {t['arn']}, every {period} days.",
        "commands": [f"aws kms enable-key-rotation --key-id {arn} --rotation-period-in-days {period} "
                     f"--region {region}"],
        "check": f"aws kms get-key-rotation-status --key-id {arn} --region {region}",
        "needs": f"kms:EnableKeyRotation on the key, in account {t['account']}",
    }  # fmt: skip


def _cm_target(a: dict) -> dict | None:
    ex = a.get("extra") or {}
    ref = str((ex.get("cert_manager") or {}).get("certificate") or "")
    ns, _, name = ref.partition("/")
    if a.get("source_type") != "kubernetes" or a.get("kind") != "certificate" or not _K8S_NAME.match(ns) or \
            not _K8S_NAME.match(name) or len(ns) > 63:  # fmt: skip
        return None
    return {"cluster": str(ex.get("cluster") or ""), "namespace": ns, "name": name}


def _cm_steps(t: dict, cfg: dict) -> dict:
    ns, name = shlex.quote(t["namespace"]), shlex.quote(t["name"])
    where = f" in cluster {t['cluster']}" if t["cluster"] else ""
    return {
        "change": f"Have cert-manager issue Certificate {t['namespace']}/{t['name']}{where} again, with its own "
                  "issuer.",
        "commands": [f"cmctl renew --namespace {ns} {name}"],
        "check": f"kubectl get certificate --namespace {ns} {name}",
        "needs": f"patch on certificates/status in namespace {t['namespace']}, with a kubeconfig for the cluster",
    }  # fmt: skip


FIXES: dict[str, Fix] = {
    "aws-kms-enable-rotation": Fix(
        "aws-kms-enable-rotation", "Turn on automatic rotation of an AWS KMS key", ("rotation-disabled",),
        _kms_target, _kms_steps, "customer-managed symmetric AWS KMS key"),
    "cert-manager-renew": Fix(
        "cert-manager-renew", "Renew a cert-manager certificate now",
        ("cert-expired", "cert-expiring-critical", "cert-expiring-soon"),
        _cm_target, _cm_steps, "certificate managed by cert-manager"),
}  # fmt: skip
BY_RULE = {r: f for f in FIXES.values() for r in f.rules}


@dataclass
class Settings:
    enabled: bool
    queue: Path
    expires_hours: int
    raw: dict[str, Any]

    @classmethod
    def from_config(cls, block: dict[str, Any] | None, base_dir: str | Path = ".") -> Settings:
        block = dict(block or {})
        q = Path(str(block.get("queue") or "proposals")).expanduser()
        return cls(enabled=block.get("enabled") is True, queue=q if q.is_absolute() else Path(base_dir) / q,
                   expires_hours=int(block.get("expires_hours") or 168), raw=block)  # fmt: skip

    def fix_cfg(self, name: str) -> dict[str, Any]:
        return dict(self.raw.get(name) or {})

    def require_enabled(self) -> None:
        if not self.enabled:
            raise ProposalError("proposals are turned off (proposals.enabled is not true in the config)")


class Queue:
    """One JSON file per proposal, in keycensus's own folder."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def _p(self, pid: str) -> Path:
        if not _ID.match(pid):
            raise ProposalError(f"{pid!r} is not a proposal id")
        return self.root / f"{pid}.json"

    def read(self, pid: str) -> dict[str, Any] | None:
        p = self._p(pid)
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None

    def write(self, body: dict[str, Any]) -> Path:
        p = self._p(body["id"])
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(body, indent=2, sort_keys=True) + "\n")
        return p

    def ids(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("*.json") if _ID.match(p.stem)) if self.root.is_dir() else []

    def status(self, pid: str, inventory: dict[str, Any] | None = None) -> str:
        """open, expired, or (given a newer inventory) cleared: the finding is no longer there."""
        p = self.read(pid) or {}
        f = p.get("finding") or {}
        if inventory is not None and not any(
                x.get("rule_id") == f.get("rule_id") and x.get("asset_id") == f.get("asset_id")
                for x in inventory.get("findings") or []):  # fmt: skip
            return "cleared"
        return "expired" if p.get("expires", "9") < _iso(now()) else "open"


def candidates(d: dict[str, Any]) -> list[tuple[Fix, dict, dict]]:
    """(fix, finding, target) for every finding of yours that keycensus can propose a fix for."""
    assets = {a.get("id"): a for a in d.get("assets") or []}
    out = []
    for f in d.get("findings") or []:
        fix = BY_RULE.get(f.get("rule_id"))
        if fix is None or (f.get("fix_owner") or "you") != "you":
            continue
        a = assets.get(f.get("asset_id"))
        target = fix.target(a) if a else None
        if target is not None:
            out.append((fix, f, target))
    return out


def propose(d: dict[str, Any], settings: Settings, rule_id: str, asset_id: str, proposed_by: str,
            audit: Any = None) -> dict[str, Any]:  # fmt: skip
    """The proposal that clears one finding, written to the queue. Changes nothing anywhere else."""
    settings.require_enabled()
    f = next((x for x in d.get("findings") or [] if x.get("rule_id") == rule_id and x.get("asset_id") == asset_id),
             None)  # fmt: skip
    if f is None:
        raise ProposalError(f"no finding {rule_id} on asset {asset_id} in this inventory")
    fix = BY_RULE.get(rule_id)
    if fix is None:
        raise ProposalError(f"keycensus has no fix to propose for {rule_id}; it has fixes for "
                            f"{', '.join(sorted(BY_RULE))}")  # fmt: skip
    if (f.get("fix_owner") or "you") != "you":
        raise ProposalError(f"this finding is for {f.get('fix_owner')} to fix, not you")
    a = next((x for x in d.get("assets") or [] if x.get("id") == asset_id), None)
    target = fix.target(a) if a else None
    if target is None:
        raise ProposalError(f"{fix.name} applies only to a {fix.kind}")
    q = Queue(settings.queue)
    for pid in q.ids():
        old = q.read(pid) or {}
        if old.get("fix") == fix.name and old.get("target") == target and q.status(pid) == "open":
            return {**old, "status": "open", "existing": True}
    created = now()
    body = {
        "fix": fix.name,
        "title": fix.title,
        "target": target,
        **fix.steps(target, settings.fix_cfg(fix.name)),
        "finding": {"rule_id": rule_id, "asset_id": asset_id, "severity": f.get("severity")},
        "inventory_generated_at": d.get("generated_at"),
        "proposed_by": proposed_by,
        "created": _iso(created),
        "expires": _iso(created + timedelta(hours=settings.expires_hours)),
        "note": "keycensus does not make this change. A person runs these commands with their own credentials.",
    }
    body["id"] = hashlib.sha256(_canonical(body)).hexdigest()[:16]
    q.write(body)
    if audit:
        audit.write("proposal.created", id=body["id"], fix=fix.name, target=target, proposed_by=proposed_by,
                    rule=rule_id, asset=asset_id)  # fmt: skip
    return {**body, "status": "open", "existing": False}
