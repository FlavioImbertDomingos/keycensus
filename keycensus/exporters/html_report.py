"""Self-contained HTML report: one file, no external assets, prints nicely."""

from __future__ import annotations

from importlib import resources

from jinja2 import Environment

from .. import __version__
from ..analysis import strength
from ..analysis.controls import describe
from ..linking import impact, link_entry, unowned
from ..model import KIND_ALGORITHM, KIND_LIBRARY, KIND_PROTOCOL, Inventory, iso

_Q_CSS = {
    strength.QUANTUM_VULNERABLE: "vuln",
    strength.QUANTUM_REDUCED: "reduced",
    strength.QUANTUM_SAFE: "safe",
    strength.QUANTUM_HYBRID: "hybrid",
    strength.CLASSICALLY_WEAK: "weak",
    strength.QUANTUM_UNKNOWN: "",
}


def _env() -> Environment:
    env = Environment(autoescape=True)  # the report is HTML; never render unescaped
    return env


def _migration(inv: Inventory) -> dict | None:
    if not inv.applications:
        return None
    from ..analysis.migration import plan  # noqa: PLC0415

    day = inv.generated_at.date() if hasattr(inv.generated_at, "date") else None
    return plan(inv, today=day)


def _pci(inv: Inventory) -> dict | None:
    from ..analysis.pci_scope import compute  # noqa: PLC0415

    return compute({"assets": [a.to_dict() for a in inv.assets],
                    "applications": [x.to_dict() for x in inv.applications],
                    "findings": [f.to_dict() for f in inv.findings]})  # fmt: skip


def render(inv: Inventory) -> str:
    template_text = resources.files("keycensus.templates").joinpath("report.html").read_text(encoding="utf-8")
    tpl = _env().from_string(template_text)

    assets = []
    pqc = {"vulnerable": 0, "reduced": 0, "safe": 0, "weak": 0, "unknown": 0, "total": 0}
    kex = {"classical": 0, "hybrid": 0, "pqc": 0, "unprobed": 0}
    for a in inv.assets:
        d = a.to_dict()
        s = strength.assess(a)
        probed = a.kind != KIND_PROTOCOL or a.key_exchange
        d["quantum_class"] = s.quantum_class if probed else "n/a"
        d["q_css"] = _Q_CSS.get(s.quantum_class, "") if probed else ""
        if a.kind == KIND_LIBRARY and (a.extra or {}).get("hsm"):  # an HSM token: its post-quantum mechanisms
            pq = (a.extra or {}).get("pqc_mechanisms")
            d["quantum_class"] = "PQC: " + (", ".join(pq) if pq else "none" if pq == [] else "unknown")
            d["q_css"] = _Q_CSS.get(strength.QUANTUM_SAFE if pq else strength.QUANTUM_VULNERABLE if pq == [] else "",
                                    "")  # fmt: skip
        elif a.kind == KIND_LIBRARY:  # a library has no key: show whether it can offer post-quantum TLS
            pq = str((a.extra or {}).get("pq_hybrid") or "unknown")
            d["quantum_class"] = f"PQ TLS: {pq}"
            d["q_css"] = _Q_CSS.get({"default": strength.QUANTUM_SAFE, "supported": strength.QUANTUM_HYBRID,
                                     "build-dependent": strength.QUANTUM_HYBRID,
                                     "no": strength.QUANTUM_VULNERABLE}.get(pq, ""), "")  # fmt: skip
            eol = str((a.extra or {}).get("end_of_support") or "")
            d["state"] = "past end of support" if eol and eol < (iso(inv.generated_at) or "")[:10] else "—"
        if a.kind == KIND_PROTOCOL and not {"cleartext", "dnp3"} & set(a.extra or {}):
            kex[{strength.QUANTUM_VULNERABLE: "classical", strength.QUANTUM_HYBRID: "hybrid",
                 strength.QUANTUM_SAFE: "pqc"}.get(s.quantum_class, "unprobed")] += 1  # fmt: skip
        d["created"] = (iso(a.created) or "")[:10] or None
        d["last_rotated"] = (iso(a.last_rotated) or "")[:10] or None
        d["expires"] = (iso(a.expires) or "")[:10] or None
        d["used_by_ids"] = [u.get("id", "") for u in a.used_by]
        assets.append(d)
        if a.kind not in (KIND_PROTOCOL, KIND_ALGORITHM, KIND_LIBRARY):
            pqc["total"] += 1
            key = {
                strength.QUANTUM_VULNERABLE: "vulnerable",
                strength.QUANTUM_REDUCED: "reduced",
                strength.QUANTUM_SAFE: "safe",
                strength.CLASSICALLY_WEAK: "weak",
            }.get(s.quantum_class, "unknown")
            pqc[key] += 1

    control_counts: dict[str, int] = {}
    for f in inv.findings:
        for c in f.controls:
            control_counts[c] = control_counts.get(c, 0) + 1
    controls = [
        {"id": cid, "count": n, **describe(cid)}
        for cid, n in sorted(control_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    control_titles = {cid: describe(cid)["title"] for cid in control_counts}

    # the severity tiles count what is yours to fix, like the executive summary; the rest is shown as "+N"
    yours = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    others = dict(yours)
    for f in inv.findings:
        (yours if (f.fix_owner or "you") == "you" else others)[f.severity] = (
            yours if (f.fix_owner or "you") == "you" else others
        ).get(f.severity, 0) + 1
    return tpl.render(
        severity_yours=yours,
        severity_others=others,
        generated_at=iso(inv.generated_at),
        policy=(inv.policy_pack or {}).get("ref") or inv.policy_name,
        policy_pack=inv.policy_pack or {},
        summary=inv.summary(),
        findings=[f.to_dict() for f in inv.findings],
        assets=assets,
        locations={a.id: a.location for a in inv.assets if a.location and a.location != a.name},
        sources=[
            {
                "name": s.name,
                "type": s.type,
                "assets": len(s.assets),
                "error": s.error,
                "status": s.status,
                "coverage": s.coverage.describe(),
                "optional_denied": sorted(s.coverage.optional_denied),
                "carried": s.carried,
                "duration_seconds": round(s.duration_seconds, 2),
            }
            for s in inv.sources
        ],
        ignored=[{**row, "source": s.name} for s in inv.sources for row in s.coverage.ignored],
        unresolved=[{**row, "source": s.name} for s in inv.sources for row in s.coverage.unresolved],
        pci=_pci(inv),
        migration=_migration(inv),
        cmdb=inv.cmdb,
        unowned=[
            {"id": a.id, "name": a.name, "kind": a.kind, "source": a.source, "template": link_entry(a)}
            for a in unowned(inv)
        ],  # fmt: skip
        scan_status=inv.status,
        pqc=pqc,
        executive=inv.executive(),
        kex=kex,
        applications=impact(inv),
        controls=controls,
        control_titles=control_titles,
        version=__version__,
        **_identity_context(inv),
        **_usage_context(inv),
    )


def _usage_context(inv) -> dict:
    """Observed use from the audit logs: per key and principal, authorised but unseen, unknown keys."""
    from ..usage import LOG_TITLES, rows  # noqa: PLC0415

    if not inv.usage:
        return {"usage": None}
    not_seen = [{"asset": a.name, "source": a.source, **u} for a in inv.assets
                for u in (a.observed_use or {}).get("authorized_not_seen") or []]  # fmt: skip
    idle = [{"asset": a.name, "source": a.source, "denied": a.observed_use.get("denied", 0)} for a in inv.assets
            if a.observed_use is not None and not a.observed_use.get("succeeded")]  # fmt: skip
    logs = [lg | {"title": LOG_TITLES.get(lg["type"], lg["type"])} for lg in inv.usage.get("logs") or []]
    return {"usage": {"logs": logs, "error": inv.usage.get("error"), "rows": rows(inv), "not_seen": not_seen,
                      "idle": idle, "window_days": inv.usage.get("window_days")}}  # fmt: skip


def _identity_context(inv) -> dict:
    """Identities seen in more than one place, and the relationships between identities, by name."""
    from ..identity import group, relationships  # noqa: PLC0415

    idents = group(inv.assets)
    names = {i.id: f"{i.name} ({i.kind})" for i in idents}
    return {
        "multi_place": [i.to_dict() for i in idents if i.places > 1],
        "relationships": [
            r | {"from_name": names.get(r["from"], r["from"]), "to_name": names.get(r["to"], r["to"])}
            for r in relationships(inv.assets, idents)
        ],  # fmt: skip
    }
