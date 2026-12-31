"""Risk-based post-quantum migration plan: which application moves first, and why.

The executive summary says how many keys fall due at each NIST date. A migration is planned per application,
so this ranks applications by the risk a quantum computer poses to each, using Mosca's inequality: the data an
application protects today is at risk if

    X (how long it must stay confidential) + Y (how long the migration takes) > Z (years until a
    cryptographically relevant quantum computer)

Data encrypted under RSA or elliptic-curve key establishment today can be recorded now and read later
("harvest now, decrypt later"), so X counts for key-establishment keys and classical key exchange. Signatures
cannot be forged retroactively, so they only need to move before Z.

Per application, from what you declare and what the scan saw:

    applications:
      - name: payments-api
        owner: payments-team
        risk:
          classification: pci          # public | internal | confidential | restricted | pci
          confidential_years: 7        # X; else a default for the classification
          exposure: internet           # else from what the scan saw: public endpoints and CT logs
          replacement: supported       # supported | planned | unsupported | unknown
          migration_years: 2           # Y; else from the effort the scan sees

Each application also says whether swapping the algorithms in its code is a code change or a configuration
change (analysis/agility.py), when it uses code the `code` collector scanned.

Z defaults to the years left until the end of 2032, when NIST disallows the last quantum-vulnerable algorithms;
it is a planning assumption, not a prediction, and `--crqc-year` changes it. Separately from Mosca, an
application is flagged as late when its key-establishment move would finish after 2030 (the date in EO 14412), or
when the move of anything linked to it would finish after NIST disallows the algorithm it uses: the end of 2027
for P-256, Ed25519 and other curves under 384 bits, the end of 2032 for RSA and larger curves.
Anything that is assumed rather than declared says so, so the plan can be checked and corrected.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from ..model import KIND_ALGORITHM, KIND_LIBRARY, KIND_PROTOCOL, CryptoAsset, Inventory
from . import agility, strength, transitions
from .executive import _is_ca, _use

# X by classification, in years, when an application does not declare confidential_years. Card data: cards
# expire within about five years, but stored PAN and cryptograms outlive the card in logs and backups.
CONFIDENTIAL_YEARS = {"public": 0, "internal": 2, "confidential": 5, "restricted": 10, "pci": 7, "unknown": 5}
SENSITIVITY = {"public": 0, "internal": 1, "unknown": 2, "confidential": 2, "restricted": 3, "pci": 3}
EXPOSURE = {"internet": 2, "partner": 1, "internal": 0, "unknown": 1}
REPLACEMENT = {"supported": 0, "planned": 1, "unknown": 1, "unsupported": 2}
DEFAULT_CRQC_YEAR = transitions.CLASSICAL_DISALLOWED.year
KEX_DEADLINE = date(2030, 12, 31)  # EO 14412: post-quantum key establishment
PUBLIC_SOURCES = {"ct"}


ALIASES = {"highly confidential": "restricted", "secret": "restricted", "strictly confidential": "restricted",
           "cardholder": "pci", "cardholder data": "pci", "chd": "pci", "pci dss": "pci", "internal use": "internal",
           "internal only": "internal", "general": "internal", "sensitive": "confidential"}  # fmt: skip


def _classification(value: Any) -> str:
    v = str(value or "").strip().lower()
    v = ALIASES.get(v, v)
    return v if v in SENSITIVITY else "unknown"


def _years_until(year: int, today: date) -> float:
    return round((date(year, 12, 31) - today).days / 365.25, 1)


def _effort(vuln: list[CryptoAsset], endpoints: list[CryptoAsset]) -> tuple[str, int, str]:
    """(size, migration years, why). Each distinct place a key lives is work; HSMs, payment HSMs and CAs are
    slower to change than a software key."""
    n = len(vuln) + len(endpoints)
    places = {a.source for a in vuln + endpoints}
    hard = {a.source_type for a in vuln} & {"pkcs11", "atalla", "ciphertrust", "keysafe5", "adcs", "voltage"}
    cas = sum(1 for a in vuln if _is_ca(a))
    size = "small" if n <= 3 else "medium" if n <= 10 else "large"
    if hard or cas:
        size = {"small": "medium", "medium": "large", "large": "large"}[size]
    years = {"small": 1, "medium": 2, "large": 3}[size]
    bits = [f"{n} key(s), certificate(s) and endpoint(s) in {len(places)} place(s)"]
    if hard:
        bits.append("hardware or payment key stores (" + ", ".join(sorted(hard)) + ")")
    if cas:
        bits.append(f"{cas} CA certificate(s)")
    return size, years, "; ".join(bits)


def _exposure(assets: list[CryptoAsset]) -> str:
    if any(a.source_type in PUBLIC_SOURCES for a in assets):
        return "internet"
    if any(a.kind == KIND_PROTOCOL for a in assets):
        return "internal"  # an endpoint the scan reached; whether the internet can reach it is not known here
    return "unknown"


def plan(inv: Inventory, today: date | None = None, crqc_year: int = DEFAULT_CRQC_YEAR) -> dict[str, Any]:
    today = today or date.today()
    z = _years_until(crqc_year, today)
    by_id = {a.id: a for a in inv.assets}
    rows = []
    claimed: set[str] = set()
    agile = agility.for_applications(inv)
    for app in inv.applications:
        assets = [by_id[i] for i in app.asset_ids if i in by_id]
        claimed |= {a.id for a in assets}
        assessed = [
            (a, strength.assess(a).quantum_class) for a in assets if a.kind not in (KIND_ALGORITHM, KIND_LIBRARY)
        ]
        vuln = [a for a, q in assessed if q == strength.QUANTUM_VULNERABLE and a.kind != KIND_PROTOCOL]
        classical_eps = [a for a, q in assessed if a.kind == KIND_PROTOCOL and q == strength.QUANTUM_VULNERABLE]
        ready = [a for a, q in assessed if q in (strength.QUANTUM_HYBRID, strength.QUANTUM_SAFE)]
        kex = [a for a in vuln if _use(a) != "signature"] + classical_eps
        sig = [a for a in vuln if _use(a) == "signature"]
        risk = dict(getattr(app, "risk", None) or {})
        declared = set(risk)
        cls = _classification(risk.get("classification") or ("pci" if app.pci_scope else "unknown"))
        x = float(risk.get("confidential_years", CONFIDENTIAL_YEARS.get(cls, 5)))
        exposure = str(risk.get("exposure") or _exposure(assets)).lower()
        size, auto_y, effort_why = _effort(vuln, classical_eps)
        y = float(risk.get("migration_years", auto_y))
        replacement = str(risk.get("replacement") or ("supported" if ready else "unknown")).lower()
        at_risk = bool(kex) and x + y > z
        sig_late = bool(sig) and y > z
        done = today + timedelta(days=int(y * 365.25))
        late_2030 = bool(kex) and done > KEX_DEADLINE
        dates = [t.disallowed_after for t in map(transitions.for_asset, vuln + classical_eps)
                 if t and t.disallowed_after]  # fmt: skip
        nist_date = min(dates, default=None)
        late_nist = nist_date is not None and done > nist_date
        score = (
            (100 if at_risk else 0)
            + (40 if sig_late else 0)
            + (30 if late_2030 or late_nist else 0)
            + 10 * SENSITIVITY.get(cls, 2)
            + 8 * EXPOSURE.get(exposure, 1)
            + 4 * REPLACEMENT.get(replacement, 1)
            + {"small": 0, "medium": 3, "large": 6}[size]
            + min(len(kex), 10)
        )
        why = []
        if not vuln and not classical_eps:
            why.append("nothing quantum-vulnerable is linked to it")
            score = 0
        elif at_risk:
            why.append(f"harvest now, decrypt later: its data must stay confidential {x:g} years and the move takes "
                       f"{y:g}, {x + y:g} in all, past the {z:g} years assumed until a quantum computer")  # fmt: skip
        elif kex:
            why.append(f"{len(kex)} key-establishment key(s) or endpoint(s), but X + Y = {x + y:g} fits in Z = {z:g}")
        if late_2030:
            why.append(f"at {y:g} year(s), moving its key establishment finishes after 2030, the date in EO 14412")
        if late_nist:
            what = (
                "P-256, Ed25519 and similar curves"
                if nist_date == transitions.SMALL_CURVES_DISALLOWED
                else "RSA and the like"
            )
            why.append(
                f"at {y:g} year(s), the move finishes after {nist_date.year}, when NIST disallows new use of {what}"
            )
        if sig_late:
            why.append(f"the signing keys take {y:g} years to replace, longer than the {z:g} left")
        if vuln or classical_eps:
            why.append(f"{cls} data" + ("" if "classification" in declared else
                                         " (assumed: declare risk.classification)"))  # fmt: skip
            why.append(f"{exposure} exposure" + ("" if "exposure" in declared else " (from the scan)"))
            why.append(f"effort {size}: {effort_why}")
            if replacement in ("unsupported", "unknown"):
                why.append(f"post-quantum support {replacement}: check with the vendor before planning dates")
        ag = agile.get(app.name)
        close = bool(kex) and z - (x + y) <= 2
        if not vuln and not classical_eps:
            priority = "nothing to move"
        elif at_risk or late_2030 or late_nist:
            priority = "start now"
        elif close or (kex and SENSITIVITY.get(cls, 2) >= 3) or score >= 40:
            priority = "next"
            if close and not at_risk:
                why.append(f"only {z - (x + y):g} year(s) of margin before Z")
        else:
            priority = "later"
        rows.append({
            "application": app.name, "owner": app.owner, "score": score, "priority": priority,
            "classification": cls, "confidential_years": x, "exposure": exposure, "replacement": replacement,
            "effort": size, "migration_years": y,
            "mosca": {"x": x, "y": y, "z": z, "at_risk": at_risk, "margin_years": round(z - (x + y), 1),
                      "applies": bool(kex)},
            "late_for_2030": late_2030,
            "nist_disallowed_after": nist_date.isoformat() if nist_date else None, "late_for_nist": late_nist,
            "agility": ag,
            "key_establishment": len(kex), "signatures": len(sig), "already_post_quantum": len(ready),
            "assets": [a.id for a in kex + sig][:50],
            "assumed": sorted({"classification", "confidential_years", "exposure", "replacement",
                               "migration_years"} - declared),
            "why": why,
        })  # fmt: skip
    rows.sort(key=lambda r: (-r["score"], r["application"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    orphans = [a for a in inv.assets if a.id not in claimed and a.kind not in (KIND_ALGORITHM, KIND_LIBRARY)
               and strength.assess(a).quantum_class == strength.QUANTUM_VULNERABLE]  # fmt: skip
    return {
        "as_of": today.isoformat(), "crqc_year": crqc_year, "z_years": z,
        "applications": rows,
        "unassigned_vulnerable": len(orphans),
        "note": (f"Z is a planning assumption (the end of {crqc_year}; NIST disallows the last quantum-vulnerable "
                 "algorithms after 2032), not a prediction. Values marked assumed are defaults: declare them under "
                 "each application's risk: block."),
    }  # fmt: skip


def render_text(p: dict[str, Any]) -> str:
    lines = [f"Post-quantum migration order (Z = {p['z_years']:g} years to {p['crqc_year']}, as of {p['as_of']})", ""]
    if not p["applications"]:
        lines.append("No applications are declared, so there is nothing to rank. Link keys to applications first "
                     "(applications:, SBOMs or a CMDB export).")  # fmt: skip
    for r in p["applications"]:
        m = r["mosca"]
        lines.append(f"{r['rank']:>2}. {r['application']}  [{r['priority']}]  owner: {r['owner'] or 'unknown'}")
        verdict = "AT RISK" if m["at_risk"] else "fits" if m["applies"] else "no key establishment to harvest"
        lines.append(f"    X {m['x']:g} + Y {m['y']:g} vs Z {m['z']:g}: {verdict}; "
                     f"{r['key_establishment']} key-establishment, {r['signatures']} signature, "
                     f"{r['already_post_quantum']} already post-quantum")  # fmt: skip
        for w in r["why"]:
            lines.append(f"    - {w}")
        if r.get("agility"):
            a = r["agility"]
            lines.append(f"    - algorithms in its code: {a['verdict']} to swap ({a['why']})")
    if p["unassigned_vulnerable"]:
        lines += ["", f"{p['unassigned_vulnerable']} quantum-vulnerable key(s) and certificate(s) belong to no "
                  "application and are not ranked."]  # fmt: skip
    lines += ["", p["note"]]
    return "\n".join(lines) + "\n"
