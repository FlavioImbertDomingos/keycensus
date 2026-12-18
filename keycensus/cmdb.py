"""Owners from the CMDB: a ServiceNow export read as applications with owners, matched to assets.

    cmdb:
      file: exports/cmdb_ci_business_app.csv    # CSV, or the JSON a ServiceNow table API call returns
      tag_keys: [app, application, app_id]      # asset tags whose value names the application (default)
      fields:                                   # only to override the default column names below
        owner: [owned_by, support_group]

Each row is an application. Its name, owner, ids, hostnames and cloud accounts come from the first column
of each list below that has a value; lists in a cell are separated by commas, semicolons or spaces.
ServiceNow's `sysparm_display_value=all` cells ({"display_value": ..., "value": ...}) give their display value.

An asset matches a row when:

- a hostname of the row is the asset's host (`host:port` names and locations, certificate SANs and CN);
- a cloud account of the row appears in the asset's ARN, resource id or location (AWS account, Azure
  subscription, GCP project);
- one of the asset's `tag_keys` tags equals the row's name or one of its ids.

One matching row links the asset to that application. Two or more is ambiguous, and keycensus never picks:
the asset is listed with every candidate and why each matched, for a person to settle with `applications:`.
An asset nothing matches is unmatched, unless `applications:` already linked it.
"""

from __future__ import annotations

import csv
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import Application, CryptoAsset, Inventory

log = logging.getLogger(__name__)

DEFAULT_FIELDS: dict[str, list[str]] = {
    "name": ["name", "u_application_name", "display_name"],
    "owner": ["owned_by", "managed_by", "u_owner", "owner", "support_group", "assignment_group"],
    "ids": ["number", "u_application_id", "app_id", "correlation_id", "sys_id"],
    "hosts": ["host_name", "fqdn", "u_hosts", "hosts", "hostnames", "ip_address", "url"],
    "classification": ["data_classification", "u_data_classification", "classification"],
    "accounts": ["u_cloud_account", "cloud_accounts", "account_id", "u_aws_account", "u_azure_subscription",
                 "subscription_id", "u_gcp_project", "project_id"],
}  # fmt: skip
DEFAULT_TAG_KEYS = ["app", "application", "app_id", "application_id", "cmdb_ci", "service"]
LIST_CAP = 200
_SPLIT = re.compile(r"[,;\s]+")
_CN = re.compile(r"CN=([^,/]+)", re.I)


class CmdbError(ValueError):
    pass


@dataclass
class Row:
    name: str
    owner: str | None
    ids: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)
    classification: str | None = None


def _cell(v: Any) -> str:
    if isinstance(v, dict):  # ServiceNow sysparm_display_value=all
        v = v.get("display_value") or v.get("value")
    return "" if v is None else str(v).strip()


def _first(rec: dict[str, Any], names: list[str]) -> str:
    for n in names:
        v = _cell(rec.get(n))
        if v:
            return v
    return ""


def _all(rec: dict[str, Any], names: list[str]) -> list[str]:
    out: list[str] = []
    for n in names:
        for part in _SPLIT.split(_cell(rec.get(n))):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


def _host(text: str) -> str:
    t = re.sub(r"^[a-z]+://", "", text.strip().lower())
    t = t.split("/", 1)[0]
    if t.startswith("["):  # [::1]:443
        return t[1:].split("]", 1)[0]
    return t.rsplit(":", 1)[0] if t.count(":") == 1 else t


def read(path: str | Path, fields: dict[str, list[str]] | None = None) -> list[Row]:
    """The rows of a CMDB export, CSV or JSON."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise CmdbError(f"cmdb: cannot read {path}: {exc}") from exc
    if path.suffix.lower() == ".json" or text.lstrip().startswith(("[", "{")):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise CmdbError(f"cmdb: {path} is not valid JSON: {exc}") from exc
        records = data.get("result", data.get("records")) if isinstance(data, dict) else data
        if not isinstance(records, list):
            raise CmdbError(f'cmdb: {path}: expected a list of records, or {{"result": [...]}}')
    else:
        records = list(csv.DictReader(text.splitlines()))
    cols = {k: list(v) for k, v in DEFAULT_FIELDS.items()}
    for k, v in (fields or {}).items():
        if k not in cols:
            raise CmdbError(f"cmdb.fields: unknown field {k!r} (known: {', '.join(cols)})")
        cols[k] = [v] if isinstance(v, str) else [str(x) for x in v]
    rows = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        name = _first(rec, cols["name"])
        if not name:
            continue
        rows.append(Row(name=name, owner=_first(rec, cols["owner"]) or None, ids=_all(rec, cols["ids"]),
                        hosts=[_host(h) for h in _all(rec, cols["hosts"])],
                        accounts=[a for a in _all(rec, cols["accounts"]) if len(a) >= 6],
                        classification=_first(rec, cols["classification"]).lower() or None))  # fmt: skip
    return rows


_ENDPOINT = re.compile(r"^([a-z]+://)?(\[[^\]]+\]|[^/\s:]+):\d+$", re.I)


def _asset_hosts(a: CryptoAsset) -> set[str]:
    """Hostnames an asset is on or for: endpoint names (host:port), certificate SANs and CN. A plain key name
    is not a hostname, so it is never compared with one."""
    out = {_host(t) for t in (a.name or "", a.location or "") if _ENDPOINT.match(t.strip())}
    ex = a.extra or {}
    out |= {str(s).lower() for s in ex.get("sans") or []}
    if a.subject and (m := _CN.search(a.subject)):
        out.add(m[1].strip().lower())
    return {h for h in out if h}


def _tokens(a: CryptoAsset) -> set[str]:
    text = " ".join(str(x) for x in (a.native_id, a.location) if x)
    return {t for t in re.split(r"[:/\s]+", text) if t}


def matches(row: Row, a: CryptoAsset, tag_keys: list[str]) -> list[str]:
    why = []
    hosts = _asset_hosts(a)
    why += [f"hostname {h}" for h in row.hosts if h in hosts]
    toks = _tokens(a)
    why += [f"cloud account {acct}" for acct in row.accounts if acct in toks]
    names = {row.name.lower(), *(i.lower() for i in row.ids)}
    tags = {k.lower(): str(v).lower() for k, v in (a.tags or {}).items()}
    why += [f"tag {k}={tags[k]}" for k in tag_keys if tags.get(k.lower()) in names]
    return why


def apply(inv: Inventory, block: dict[str, Any], base_dir: str | Path | None = None) -> dict[str, Any]:
    """Match the export to the inventory's assets, link the unambiguous ones, and return the summary that
    goes in inventory.json as `cmdb`."""
    if not isinstance(block, dict) or not block.get("file"):
        raise CmdbError("cmdb needs 'file': the path of a ServiceNow export (CSV or JSON)")
    path = Path(block["file"])
    if base_dir and not path.is_absolute():
        path = Path(base_dir) / path
    rows = read(path, block.get("fields"))
    tag_keys = [str(k) for k in block.get("tag_keys") or DEFAULT_TAG_KEYS]
    apps = {a.name: a for a in inv.applications}
    matched, ambiguous, unmatched = 0, [], []
    for a in inv.assets:
        if a.kind == "key" and a.key_type == "public-key":
            continue  # the private half carries the link
        cands = {r.name: (r, why) for r in rows if (why := matches(r, a, tag_keys))}
        if len(cands) == 1:
            ((row, why),) = cands.values()
            app = apps.get(row.name)
            if app is None:
                ids = ", ".join(row.ids[:2]) or "no id"
                app = apps[row.name] = Application(name=row.name, owner=row.owner, description=f"from the CMDB ({ids})")
                inv.applications.append(app)
            elif not app.owner and row.owner:
                app.owner = row.owner
            if row.classification and "classification" not in app.risk:
                app.risk["classification"] = row.classification
            if a.id not in app.asset_ids:
                app.asset_ids.append(a.id)
            app.matches.setdefault(a.id, []).extend(f"cmdb:{w}" for w in why)
            if app.name not in a.applications:
                a.applications.append(app.name)
            matched += 1
        elif len(cands) > 1:
            ambiguous.append({"asset_id": a.id, "name": a.name, "source": a.source, "candidates": [
                {"application": n, "owner": r.owner, "why": w} for n, (r, w) in sorted(cands.items())]})  # fmt: skip
        elif not a.applications and a.kind != "algorithm":
            unmatched.append({"asset_id": a.id, "name": a.name, "kind": a.kind, "source": a.source})
    summary = {
        "file": str(block["file"]),
        "rows": len(rows),
        "applications_matched": sorted(
            {n for n, x in apps.items() if any(m.startswith("cmdb:") for ms in x.matches.values() for m in ms)}
        ),  # fmt: skip
        "matched": matched,
        "ambiguous": len(ambiguous),
        "unmatched": len(unmatched),
        "ambiguous_assets": ambiguous[:LIST_CAP],
        "unmatched_assets": unmatched[:LIST_CAP],
    }
    log.info("[cmdb] %d rows: %d assets matched, %d ambiguous, %d unmatched", len(rows), matched,
             len(ambiguous), len(unmatched))  # fmt: skip
    return summary
