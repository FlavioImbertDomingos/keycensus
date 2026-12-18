"""PCI DSS scope: the keys, certificates, protocols and cipher suites that protect cardholder data.

PCI DSS 4.0.1 asks for two inventories that only cover what carries PAN:

- 4.2.1.1, the trusted keys and certificates that protect PAN in transit;
- 12.3.3, the cipher suites and protocols in use, with a plan for the deprecated ones.

keycensus cannot know which systems carry PAN, so you say so, and it never assumes the rest is out of scope:

    sources:
      - name: payments-edge
        type: tls
        endpoints: ["pay.example.com:443", "api.example.com:443"]
        pci_scope_endpoints: ["pay.example.com:*"]   # only these endpoints carry PAN
      - name: luna-payments
        type: pkcs11
        pci_scope: true                               # everything this source finds
      - name: marketing-site
        type: tls
        pci_scope: false                              # reviewed: no PAN here
    applications:
      - name: payments-api
        pci_scope: true                               # and every key linked to it

An asset is in scope when its source or endpoint is tagged in, or an in-scope application uses it. It is
out of scope only when tagged out. Everything else is untagged, and is counted and listed apart: an
inventory where nobody said "out" for an endpoint has not shown that the endpoint carries no PAN.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

IN, OUT = "in", "out"
KEYS_AND_CERTS = ("key", "certificate")
IN_USE = ("protocol", "algorithm", "library")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def declared(d: dict[str, Any]) -> bool:
    """Whether anything in the scan was tagged in or out of scope."""
    return any((a.get("tags") or {}).get("pci_scope") in (IN, OUT) for a in d.get("assets") or []) or any(
        x.get("pci_scope") is not None for x in d.get("applications") or [])  # fmt: skip


def status(a: dict[str, Any], scoped_apps: set[str], out_apps: set[str]) -> str:
    tag = (a.get("tags") or {}).get("pci_scope")
    apps = set(a.get("applications") or [])
    if tag == IN or apps & scoped_apps:
        return IN
    if tag == OUT or (apps and apps <= out_apps):
        return OUT
    return "untagged"


def _purpose(a: dict[str, Any]) -> str:
    kind = a.get("kind")
    ex = a.get("extra") or {}
    if kind == "protocol":
        proto = a.get("protocol") or "TLS"
        if ex.get("starttls"):
            return f"{proto} via {str(ex['starttls']).upper()} StartTLS"
        return f"{proto} server"
    if kind == "certificate":
        return "CA certificate" if ex.get("is_ca") else "server or client certificate"
    if kind == "algorithm":
        return "used in code: " + ", ".join(a.get("purposes") or []) if a.get("purposes") else "used in code"
    return ", ".join(a.get("purposes") or []) or "key"


def _where(a: dict[str, Any]) -> str:
    return str(a.get("location") or a.get("native_id") or a.get("source") or "")


def compute(d: dict[str, Any]) -> dict[str, Any] | None:
    """The PCI scope section, or None when nothing was tagged."""
    if not declared(d):
        return None
    apps = d.get("applications") or []
    scoped_apps = {x.get("name") for x in apps if x.get("pci_scope") is True}
    out_apps = {x.get("name") for x in apps if x.get("pci_scope") is False}
    worst: dict[str, str] = {}
    for f in d.get("findings") or []:
        cur = worst.get(f.get("asset_id"))
        if f.get("severity") != "info" and (cur is None or SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[cur]):
            worst[f.get("asset_id")] = f["severity"]
    rows: dict[str, list[dict[str, Any]]] = {IN: [], OUT: [], "untagged": []}
    for a in d.get("assets") or []:
        rows[status(a, scoped_apps, out_apps)].append(a)

    def key_row(a: dict) -> dict[str, Any]:
        return {"id": a.get("id"), "name": a.get("name"), "kind": a.get("kind"),
                "algorithm": a.get("display_algorithm"), "purpose": _purpose(a), "where": _where(a),
                "source": a.get("source"), "applications": a.get("applications") or [],
                "expires": a.get("expires"), "worst_finding": worst.get(a.get("id"))}  # fmt: skip

    def use_row(a: dict) -> dict[str, Any]:
        return {"id": a.get("id"), "name": a.get("name"), "kind": a.get("kind"), "purpose": _purpose(a),
                "where": _where(a), "source": a.get("source"), "protocol_version": a.get("protocol_version"),
                "cipher_suites": a.get("cipher_suites") or [], "key_exchange": a.get("key_exchange"),
                "weak_versions_accepted": a.get("weak_versions_accepted") or [],
                "algorithm": a.get("display_algorithm") if a.get("kind") == "algorithm" else None,
                "worst_finding": worst.get(a.get("id"))}  # fmt: skip

    inside = rows[IN]
    keys = sorted((key_row(a) for a in inside if a.get("kind") in KEYS_AND_CERTS), key=lambda r: str(r["name"]))
    used = sorted((use_row(a) for a in inside if a.get("kind") in IN_USE), key=lambda r: str(r["name"]))
    algorithms = Counter(str(a.get("display_algorithm")) for a in inside if a.get("kind") in KEYS_AND_CERTS)
    untagged = rows["untagged"]
    untagged_endpoints = sorted(str(a.get("name")) for a in untagged if a.get("kind") == "protocol")
    sources = {s: Counter() for s in sorted({str(a.get("source")) for a in d.get("assets") or []})}
    for state, items in rows.items():
        for a in items:
            sources[str(a.get("source"))][state] += 1
    return {
        "in_scope": len(inside),
        "out_of_scope": len(rows[OUT]),
        "untagged": len(untagged),
        "untagged_endpoints": len(untagged_endpoints),
        "untagged_endpoint_names": untagged_endpoints[:50],
        "complete": not untagged_endpoints,
        "keys_and_certificates": keys,  # 4.2.1.1
        "protocols_and_algorithms": used,  # 12.3.3
        "algorithms_in_scope": dict(sorted(algorithms.items())),
        "with_findings": sum(1 for r in keys + used if r["worst_finding"]),
        "applications_in_scope": sorted(x for x in scoped_apps if x),
        "sources": {s: {k: c.get(k, 0) for k in (IN, OUT, "untagged")} for s, c in sources.items()},
    }
