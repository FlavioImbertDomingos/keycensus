"""Actions after approval: the few writes keycensus may make to fix a finding, each one approved by a person.

    actions:
      enabled: true                          # false (the default) refuses every proposal and every run
      allow: [aws-kms-enable-rotation, cert-manager-renew]
      queue: /var/lib/keycensus/actions      # requests, approvals and results, one JSON file each
      approvers: [/etc/keycensus/approvers/alice.pub.pem]
      expires_hours: 72
      vault: {url: https://vault:8200, auth: approle, role_id_file: ..., secret_id_file: ...}
      aws-kms-enable-rotation:
        credentials_vault: aws/creds/keycensus-actions   # Vault AWS secrets engine: STS credentials, minutes long
        accounts: ["111122223333"]                        # scope: refused outside these
        regions: [us-east-1]
        rotation_period_days: 365
      cert-manager-renew:
        token_vault: kubernetes/creds/keycensus-renew     # Vault Kubernetes secrets engine: a service account token
        server: https://k8s.example.com:6443
        ca_file: /etc/keycensus/k8s-ca.pem
        namespaces: [payments]

How a write happens, and what each step checks, outside any model:

    propose   From a finding in inventory.json (rule and asset), by `keycensus actions propose` or the MCP
              `propose_action` tool. keycensus picks the action from the finding's rule and the target from the
              asset's structured fields (an AWS key ARN, a cert-manager Certificate's namespace and name). No text
              an agent writes and no text copied from a scanned system (a subject, a label, a description) becomes
              part of a request. A request is a JSON file with a digest over its content.
    approve   `keycensus actions approve ID --key approver.pem`: a person reads the request and signs its digest
              with an Ed25519 key. The executor accepts only signatures from the public keys in `approvers`; the
              agent never holds one. Editing a request after approval breaks the signature.
    run       `keycensus actions run ID`: refused unless actions are enabled, the action is on `allow`, the target
              is inside the action's scope, the request has not expired or run before, and a listed approver
              signed this exact request. Then keycensus takes short-lived credentials of its own from Vault (or the
              workload identity named in the config, never a person's), re-reads the live state, makes the one
              call the action is for, reads the state back, revokes the Vault lease, and writes the result.

Every proposal, approval, refusal and run goes to the audit log, with the request digest.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SIGNING_CONTEXT = b"keycensus-action-approval-v1\x00"
_ARN = re.compile(r"^arn:aws[\w-]*:kms:([a-z0-9-]+):(\d{12}):key/((?:mrk-)?[0-9a-f-]{32,36})$")
_K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_ID = re.compile(r"^[0-9a-f]{16}$")


class ActionError(RuntimeError):
    """A request keycensus refuses, with the reason."""


def now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(request: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({k: v for k, v in request.items() if k != "digest"})).hexdigest()


# ----------------------------------------------------------------- the actions
@dataclass(frozen=True)
class Action:
    name: str
    title: str
    rules: tuple[str, ...]  # findings that make an asset eligible
    target: Callable[[dict], dict | None]  # the asset's structured fields -> the target, or None
    in_scope: Callable[[dict, dict], str | None]  # (target, action config) -> why it is out of scope, or None
    describe: Callable[[dict, dict], str]  # what will be called, for the person who approves
    execute: Callable[[dict, dict, dict], dict]  # (target, action config, credentials) -> before/after state
    credentials: str  # "aws" or "kubernetes"


def _kms_target(a: dict) -> dict | None:
    ex = a.get("extra") or {}
    m = _ARN.match(str(a.get("native_id") or ""))
    if (a.get("source_type") != "aws-kms" or not m or a.get("kind") != "key" or ex.get("key_manager") != "CUSTOMER"
            or ex.get("key_spec") != "SYMMETRIC_DEFAULT" or ex.get("origin") != "AWS_KMS"):  # fmt: skip
        return None
    return {"arn": m.group(0), "region": m.group(1), "account": m.group(2), "key_id": m.group(3)}


def _kms_scope(t: dict, cfg: dict) -> str | None:
    accounts, regions = [str(x) for x in cfg.get("accounts") or []], [str(x) for x in cfg.get("regions") or []]
    if accounts and t["account"] not in accounts:
        return f"account {t['account']} is not in aws-kms-enable-rotation.accounts"
    if regions and t["region"] not in regions:
        return f"region {t['region']} is not in aws-kms-enable-rotation.regions"
    return None


def _kms_describe(t: dict, cfg: dict) -> str:
    period = int(cfg.get("rotation_period_days") or 365)
    return (f"kms:EnableKeyRotation on {t['arn']} (rotation every {period} days), after checking with "
            "kms:DescribeKey and kms:GetKeyRotationStatus that it is an enabled customer-managed symmetric key "
            "with rotation off")  # fmt: skip


def _kms_execute(t: dict, cfg: dict, creds: dict) -> dict:
    kms = creds["client"]("kms", t["region"])
    md = kms.describe_key(KeyId=t["arn"])["KeyMetadata"]
    if md.get("Arn") != t["arn"]:
        raise ActionError("the key ARN read back differs from the request")
    if md.get("KeyManager") != "CUSTOMER" or md.get("KeyState") != "Enabled" or md.get("Origin") != "AWS_KMS" or \
            (md.get("KeySpec") or md.get("CustomerMasterKeySpec")) != "SYMMETRIC_DEFAULT":  # fmt: skip
        raise ActionError(f"the key is no longer an enabled customer-managed symmetric key ({md.get('KeyState')})")
    before = bool(kms.get_key_rotation_status(KeyId=t["arn"]).get("KeyRotationEnabled"))
    if before:
        return {"before": {"rotation": True}, "after": {"rotation": True}, "changed": False,
                "note": "rotation was already on; nothing was called"}  # fmt: skip
    period = int(cfg.get("rotation_period_days") or 365)
    kw: dict[str, Any] = {"KeyId": t["arn"]}
    if period != 365:
        kw["RotationPeriodInDays"] = period
    kms.enable_key_rotation(**kw)
    after = bool(kms.get_key_rotation_status(KeyId=t["arn"]).get("KeyRotationEnabled"))
    if not after:
        raise ActionError("kms:EnableKeyRotation returned, but rotation still reads as off")
    return {"before": {"rotation": False}, "after": {"rotation": True, "period_days": period}, "changed": True}


def _cm_target(a: dict) -> dict | None:
    ex = a.get("extra") or {}
    ref = str((ex.get("cert_manager") or {}).get("certificate") or "")
    ns, _, name = ref.partition("/")
    if a.get("source_type") != "kubernetes" or a.get("kind") != "certificate" or not _K8S_NAME.match(ns) or \
            not _K8S_NAME.match(name) or len(ns) > 63:  # fmt: skip
        return None
    return {"cluster": str(ex.get("cluster") or ""), "namespace": ns, "name": name}


def _cm_scope(t: dict, cfg: dict) -> str | None:
    namespaces = [str(x) for x in cfg.get("namespaces") or []]
    if not namespaces:
        return "cert-manager-renew.namespaces is empty: name the namespaces keycensus may renew in"
    if t["namespace"] not in namespaces:
        return f"namespace {t['namespace']} is not in cert-manager-renew.namespaces"
    return None


def _cm_describe(t: dict, cfg: dict) -> str:
    return (f"set the Issuing condition on cert-manager Certificate {t['namespace']}/{t['name']} (the same as "
            "`cmctl renew`), so cert-manager issues it again with its own issuer; only the certificates/status "
            "subresource is written")  # fmt: skip


CM = ("cert-manager.io", "v1", "certificates")


def _cm_execute(t: dict, cfg: dict, creds: dict) -> dict:
    api = creds["custom"]
    obj = api.get_namespaced_custom_object(*CM[:2], t["namespace"], CM[2], t["name"])
    meta = obj.get("metadata") or {}
    if meta.get("name") != t["name"] or meta.get("namespace") != t["namespace"]:
        raise ActionError("the Certificate read back differs from the request")
    conditions = list((obj.get("status") or {}).get("conditions") or [])
    if any(c.get("type") == "Issuing" and c.get("status") == "True" for c in conditions):
        return {"before": {"issuing": True}, "after": {"issuing": True}, "changed": False,
                "note": "cert-manager is already issuing it; nothing was written"}  # fmt: skip
    conditions = [c for c in conditions if c.get("type") != "Issuing"]
    conditions.append({"type": "Issuing", "status": "True", "reason": "ManuallyTriggered",
                       "message": "Certificate re-issuance requested by keycensus after a person approved it",
                       "lastTransitionTime": _iso(now()),
                       "observedGeneration": meta.get("generation")})  # fmt: skip
    obj.setdefault("status", {})["conditions"] = conditions
    api.replace_namespaced_custom_object_status(*CM[:2], t["namespace"], CM[2], t["name"], obj)
    back = api.get_namespaced_custom_object(*CM[:2], t["namespace"], CM[2], t["name"])
    issuing = any(c.get("type") == "Issuing" and c.get("status") == "True"
                  for c in (back.get("status") or {}).get("conditions") or [])  # fmt: skip
    if not issuing:
        raise ActionError("the Issuing condition was written but does not read back")
    return {"before": {"issuing": False, "not_after": (obj.get("status") or {}).get("notAfter")},
            "after": {"issuing": True}, "changed": True}  # fmt: skip


ACTIONS: dict[str, Action] = {
    "aws-kms-enable-rotation": Action(
        "aws-kms-enable-rotation", "Turn on automatic rotation of an AWS KMS key", ("rotation-disabled",),
        _kms_target, _kms_scope, _kms_describe, _kms_execute, "aws"),
    "cert-manager-renew": Action(
        "cert-manager-renew", "Renew a cert-manager certificate now",
        ("cert-expired", "cert-expiring-critical", "cert-expiring-soon"),
        _cm_target, _cm_scope, _cm_describe, _cm_execute, "kubernetes"),
}  # fmt: skip
BY_RULE = {r: a for a in ACTIONS.values() for r in a.rules}


# ----------------------------------------------------------------- configuration
@dataclass
class Settings:
    enabled: bool
    allow: list[str]
    queue: Path
    approvers: list[Path]
    expires_hours: int
    raw: dict[str, Any]

    @classmethod
    def from_config(cls, block: dict[str, Any] | None, base_dir: str | Path = ".") -> Settings:
        block = dict(block or {})
        base = Path(base_dir)

        def path(p: str) -> Path:
            q = Path(str(p)).expanduser()
            return q if q.is_absolute() else base / q

        allow = [str(x) for x in block.get("allow") or []]
        unknown = sorted(set(allow) - set(ACTIONS))
        if unknown:
            raise ActionError(f"actions.allow names unknown action(s) {', '.join(unknown)}; "
                              f"keycensus has {', '.join(ACTIONS)}")  # fmt: skip
        return cls(enabled=block.get("enabled") is True, allow=allow,
                   queue=path(block.get("queue") or "actions"),
                   approvers=[path(p) for p in block.get("approvers") or []],
                   expires_hours=int(block.get("expires_hours") or 72), raw=block)  # fmt: skip

    def action_cfg(self, name: str) -> dict[str, Any]:
        return dict(self.raw.get(name) or {})

    def require_enabled(self) -> None:
        if not self.enabled:
            raise ActionError("actions are turned off (actions.enabled is not true in the config)")


# ----------------------------------------------------------------- the queue
class Queue:
    """requests/ID.json, approvals/ID.json, results/ID.json under one folder."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def _p(self, kind: str, rid: str) -> Path:
        if not _ID.match(rid):
            raise ActionError(f"{rid!r} is not a request id")
        return self.root / kind / f"{rid}.json"

    def read(self, kind: str, rid: str) -> dict[str, Any] | None:
        p = self._p(kind, rid)
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None

    def write(self, kind: str, rid: str, body: dict[str, Any], exclusive: bool = True) -> Path:
        p = self._p(kind, rid)
        p.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
        try:
            fd = os.open(p, flags, 0o640)
        except FileExistsError:
            raise ActionError(f"{kind[:-1]} {rid} already exists") from None
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(body, indent=2, sort_keys=True) + "\n")
        return p

    def ids(self) -> list[str]:
        d = self.root / "requests"
        return sorted(p.stem for p in d.glob("*.json")) if d.is_dir() else []

    def status(self, rid: str) -> str:
        res = self.read("results", rid)
        if res:
            return str(res.get("status"))
        req = self.read("requests", rid) or {}
        if req.get("expires") and req["expires"] < _iso(now()):
            return "expired"
        return "approved" if self.read("approvals", rid) else "pending"


# ----------------------------------------------------------------- propose
def candidates(d: dict[str, Any], settings: Settings) -> list[tuple[Action, dict, dict]]:
    """(action, finding, target) for every finding of yours that an allowed action can fix."""
    assets = {a.get("id"): a for a in d.get("assets") or []}
    out = []
    for f in d.get("findings") or []:
        act = BY_RULE.get(f.get("rule_id"))
        if act is None or act.name not in settings.allow or (f.get("fix_owner") or "you") != "you":
            continue
        a = assets.get(f.get("asset_id"))
        target = act.target(a) if a else None
        if target is not None:
            out.append((act, f, target))
    return out


def propose(d: dict[str, Any], settings: Settings, rule_id: str, asset_id: str, proposed_by: str,
            audit: Any = None) -> dict[str, Any]:  # fmt: skip
    """A request for the action that fixes one finding. Raises ActionError when no allowed action applies."""
    settings.require_enabled()
    f = next((x for x in d.get("findings") or [] if x.get("rule_id") == rule_id and x.get("asset_id") == asset_id),
             None)  # fmt: skip
    if f is None:
        raise ActionError(f"no finding {rule_id} on asset {asset_id} in this inventory")
    act = BY_RULE.get(rule_id)
    if act is None:
        raise ActionError(f"no action fixes {rule_id}; keycensus can act on "
                          f"{', '.join(sorted(BY_RULE))}")  # fmt: skip
    if act.name not in settings.allow:
        raise ActionError(f"{act.name} is not in actions.allow")
    if (f.get("fix_owner") or "you") != "you":
        raise ActionError(f"this finding is for {f.get('fix_owner')} to fix, not you")
    a = next((x for x in d.get("assets") or [] if x.get("id") == asset_id), None)
    target = act.target(a) if a else None
    if target is None:
        raise ActionError(f"{act.name} cannot act on this asset (not a supported {act.credentials} resource)")
    q = Queue(settings.queue)
    for rid in q.ids():
        old = q.read("requests", rid) or {}
        if old.get("action") == act.name and old.get("target") == target and q.status(rid) in ("pending", "approved"):
            return {**old, "status": q.status(rid), "existing": True}
    created = now()
    request = {
        "action": act.name,
        "target": target,
        "will": act.describe(target, settings.action_cfg(act.name)),
        "finding": {"rule_id": rule_id, "asset_id": asset_id, "severity": f.get("severity")},
        "inventory_generated_at": d.get("generated_at"),
        "proposed_by": proposed_by,
        "created": _iso(created),
        "expires": _iso(created + timedelta(hours=settings.expires_hours)),
    }
    request["id"] = hashlib.sha256(_canonical(request)).hexdigest()[:16]
    request["digest"] = digest(request)
    q.write("requests", request["id"], request)
    if audit:
        audit.write("action.proposed", id=request["id"], action=act.name, target=target, digest=request["digest"],
                    proposed_by=proposed_by, rule=rule_id, asset=asset_id)  # fmt: skip
    return {**request, "status": "pending", "existing": False}


# ----------------------------------------------------------------- approve
def load_approver_key(path: str | Path) -> Ed25519PrivateKey:
    data = Path(path).read_bytes()
    for block in re.findall(rb"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----", data, re.S):
        key = serialization.load_pem_private_key(block, password=None)
        if isinstance(key, Ed25519PrivateKey):
            return key
    raise ActionError(f"{path} holds no Ed25519 private key (make one with `keycensus actions approver-keygen`)")


def _public_keys(paths: list[Path]) -> dict[str, Ed25519PublicKey]:
    out = {}
    for p in paths:
        for block in re.findall(rb"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", p.read_bytes(), re.S):
            key = serialization.load_pem_public_key(block)
            if isinstance(key, Ed25519PublicKey):
                out[key_id(key)] = key
    return out


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def approve(settings: Settings, rid: str, key: Ed25519PrivateKey, approver: str, audit: Any = None) -> dict:
    settings.require_enabled()
    q = Queue(settings.queue)
    req = q.read("requests", rid)
    if req is None:
        raise ActionError(f"no request {rid}")
    if req.get("digest") != digest(req):
        raise ActionError(f"request {rid} was edited after it was proposed")
    if q.status(rid) != "pending":
        raise ActionError(f"request {rid} is {q.status(rid)}, not pending")
    pub = key.public_key()
    if key_id(pub) not in _public_keys(settings.approvers):
        raise ActionError("this key is not one of actions.approvers")
    sig = key.sign(SIGNING_CONTEXT + bytes.fromhex(req["digest"]))
    approval = {"id": rid, "digest": req["digest"], "approver": approver, "key_id": key_id(pub),
                "signature": base64.b64encode(sig).decode(), "approved_at": _iso(now())}  # fmt: skip
    q.write("approvals", rid, approval)
    if audit:
        audit.write("action.approved", id=rid, action=req["action"], digest=req["digest"], approver=approver,
                    key_id=approval["key_id"])  # fmt: skip
    return approval


# ----------------------------------------------------------------- run
_RAN = ("action.executed", "action.unchanged", "action.failed")


def _ran_in_audit(audit: Any, rid: str) -> str | None:
    """The audit log is a second record of what ran, so a deleted result file cannot make an approval run twice."""
    path = getattr(audit, "path", None)
    if not path or not Path(path).is_file():
        return None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") in _RAN and e.get("id") == rid:
            return str(e["event"]).split(".", 1)[1]
    return None


def check(settings: Settings, rid: str, audit: Any = None) -> tuple[Action, dict, dict]:
    """Every check that comes before a write. Returns (action, request, approval) or raises ActionError."""
    settings.require_enabled()
    q = Queue(settings.queue)
    req = q.read("requests", rid)
    if req is None:
        raise ActionError(f"no request {rid}")
    ran = _ran_in_audit(audit, rid)
    if ran:
        raise ActionError(f"request {rid} already ran ({ran}, in the audit log); one approval is good for one write")
    act = ACTIONS.get(str(req.get("action")))
    if act is None or act.name not in settings.allow:
        raise ActionError(f"{req.get('action')} is not in actions.allow")
    if req.get("digest") != digest(req):
        raise ActionError(f"request {rid} was edited after it was proposed")
    if q.read("results", rid):
        raise ActionError(f"request {rid} already ran ({q.status(rid)}); one approval is good for one write")
    if str(req.get("expires") or "") < _iso(now()):
        raise ActionError(f"request {rid} expired at {req.get('expires')}; propose it again")
    approval = q.read("approvals", rid)
    if approval is None:
        raise ActionError(f"request {rid} is not approved")
    keys = _public_keys(settings.approvers)
    pub = keys.get(str(approval.get("key_id")))
    if pub is None:
        raise ActionError(f"request {rid} was approved with a key that is not in actions.approvers")
    try:
        pub.verify(base64.b64decode(approval["signature"]), SIGNING_CONTEXT + bytes.fromhex(req["digest"]))
    except (InvalidSignature, ValueError, KeyError):
        raise ActionError(f"the approval of {rid} does not verify against this request") from None
    target = req.get("target") or {}
    expected = act.target(_reassemble(act, target))
    if expected != target:
        raise ActionError(f"request {rid} has a target {act.name} does not accept")
    why = act.in_scope(target, settings.action_cfg(act.name))
    if why:
        raise ActionError(f"out of scope: {why}")
    return act, req, approval


def _reassemble(act: Action, t: dict) -> dict:
    """The asset fields a target came from, so the target is validated by the same code that built it."""
    if act.name == "aws-kms-enable-rotation":
        return {"source_type": "aws-kms", "kind": "key", "native_id": t.get("arn"),
                "extra": {"key_manager": "CUSTOMER", "key_spec": "SYMMETRIC_DEFAULT", "origin": "AWS_KMS"}}  # fmt: skip
    ref = f"{t.get('namespace')}/{t.get('name')}"
    return {"source_type": "kubernetes", "kind": "certificate",
            "extra": {"cluster": t.get("cluster"), "cert_manager": {"certificate": ref}}}  # fmt: skip


def run(settings: Settings, rid: str, audit: Any = None, credentials: Callable[[Action, dict], Any] | None = None
        ) -> dict[str, Any]:  # fmt: skip
    """Check, take credentials, act, record. Refusals are recorded and raised; a failed call is recorded."""
    q = Queue(settings.queue)
    try:
        act, req, approval = check(settings, rid, audit)
    except ActionError as exc:
        if audit:
            audit.write("action.refused", id=rid, reason=str(exc))
        raise
    cfg = settings.action_cfg(act.name)
    started = now()
    try:  # nothing has been written yet: a failure here leaves the approval usable
        creds = (credentials or obtain_credentials)(act, {**cfg, "_vault": settings.raw.get("vault")})
    except Exception as exc:  # noqa: BLE001
        reason = f"no credentials: {exc.__class__.__name__}: {str(exc)[:300]}"
        if audit:
            audit.write("action.refused", id=rid, reason=reason)
        raise ActionError(reason) from None
    lease = creds.get("lease")
    try:
        outcome = act.execute(req["target"], cfg, creds)
        status = "executed" if outcome.get("changed") else "unchanged"
        error = None
    except Exception as exc:  # noqa: BLE001 - recorded as a failed run; never retried with the same approval
        outcome, status, error = {}, "failed", f"{exc.__class__.__name__}: {str(exc)[:300]}"
    finally:
        if lease:
            lease()
    result = {"id": rid, "action": act.name, "target": req["target"], "digest": req["digest"], "status": status,
              "approver": approval.get("approver"), "started": _iso(started), "finished": _iso(now()),
              **outcome, **({"error": error} if error else {})}  # fmt: skip
    q.write("results", rid, result)
    if audit:
        audit.write(f"action.{status}", id=rid, action=act.name, target=req["target"], digest=req["digest"],
                    approver=approval.get("approver"), before=outcome.get("before"), after=outcome.get("after"),
                    error=error)  # fmt: skip
    return result


# ----------------------------------------------------------------- credentials
def _vault_session(vcfg: dict | None):
    import requests  # noqa: PLC0415

    from . import secrets  # noqa: PLC0415

    cfg = dict(vcfg or secrets._vault_cfg())
    url = str(cfg.get("url") or os.environ.get("VAULT_ADDR") or "").rstrip("/")
    if not url:
        raise ActionError("credentials from Vault need actions.vault.url (or secrets.vault.url, or $VAULT_ADDR)")
    s = requests.Session()
    verify = cfg.get("verify_tls", True)
    s.verify = verify if isinstance(verify, str) else bool(verify)
    if cfg.get("namespace"):
        s.headers["X-Vault-Namespace"] = str(cfg["namespace"])
    token, _ = secrets._login(s, url, cfg)
    s.headers["X-Vault-Token"] = token
    return s, url


def _vault_lease(s, url: str, method: str, path: str, body: dict | None = None) -> tuple[dict, Callable[[], None]]:
    r = s.request(method, f"{url}/v1/{path.strip('/')}", json=body, timeout=15)
    if r.status_code >= 400:
        raise ActionError(f"Vault {method} {path} -> {r.status_code}")
    data = r.json()
    lease_id = data.get("lease_id")

    def revoke() -> None:
        if lease_id:
            try:
                s.put(f"{url}/v1/sys/leases/revoke", json={"lease_id": lease_id}, timeout=10)
            except Exception:  # noqa: BLE001 - the lease still expires on its own
                pass

    return data.get("data") or {}, revoke


def obtain_credentials(act: Action, cfg: dict) -> dict:
    """Short-lived credentials of keycensus's own: from a Vault secrets engine, or the workload's identity."""
    if act.credentials == "aws":
        import boto3  # noqa: PLC0415

        if cfg.get("credentials_vault"):
            s, url = _vault_session(cfg.get("_vault"))
            data, revoke = _vault_lease(s, url, "GET", str(cfg["credentials_vault"]))
            token = data.get("security_token") or data.get("session_token")
            sess = boto3.session.Session(aws_access_key_id=data.get("access_key"),
                                         aws_secret_access_key=data.get("secret_key"),
                                         aws_session_token=token)  # fmt: skip
            time.sleep(float(cfg.get("iam_propagation_seconds", 0)))
        elif cfg.get("role_arn"):
            sts = boto3.client("sts")
            c = sts.assume_role(RoleArn=str(cfg["role_arn"]), RoleSessionName="keycensus-action",
                                DurationSeconds=900)["Credentials"]  # fmt: skip
            sess = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                         aws_session_token=c["SessionToken"])  # fmt: skip
            revoke = None
        else:
            raise ActionError(f"{act.name} needs credentials_vault (a Vault AWS secrets engine role) or "
                              "role_arn (a role only the keycensus workload may assume); it never uses ambient "
                              "credentials")  # fmt: skip
        return {"client": lambda svc, region: sess.client(svc, region_name=region), "lease": revoke}
    if act.credentials == "kubernetes":
        from kubernetes import client, config  # noqa: PLC0415

        if cfg.get("token_vault"):
            s, url = _vault_session(cfg.get("_vault"))
            ns = (cfg.get("namespaces") or [None])[0]
            data, revoke = _vault_lease(s, url, "POST", str(cfg["token_vault"]),
                                        {"kubernetes_namespace": ns, "ttl": "10m"})  # fmt: skip
            if not cfg.get("server"):
                raise ActionError(f"{act.name}: token_vault needs server (the API server URL)")
            conf = client.Configuration()
            conf.host = str(cfg["server"])
            conf.api_key = {"authorization": "Bearer " + str(data.get("service_account_token"))}
            if cfg.get("ca_file"):
                conf.ssl_ca_cert = str(cfg["ca_file"])
            api = client.CustomObjectsApi(client.ApiClient(conf))
        elif cfg.get("in_cluster") is True:
            config.load_incluster_config()
            api, revoke = client.CustomObjectsApi(), None
        else:
            raise ActionError(f"{act.name} needs token_vault (a Vault Kubernetes secrets engine role) or "
                              "in_cluster: true (the pod's own service account); it never uses a "
                              "kubeconfig")  # fmt: skip
        return {"custom": api, "lease": revoke}
    raise ActionError(f"no credentials for {act.credentials}")
