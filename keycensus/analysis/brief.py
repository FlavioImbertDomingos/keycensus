"""The executive summary in plain words: what to fix now, what to plan, what is done, what was not checked.

Four short lines for a reader who does not know what a cipher suite is. Red is for critical and high findings
only. Quantum migration is planning, so it never sets the tone, and a scan that could not look never reads as an
all-clear. The figures and dates behind these lines are in `executive.summarize`.
"""

from __future__ import annotations

import re
from typing import Any

from ..model import SCAN_COMPLETE, SCAN_FAILED, Finding, Inventory, SourceResult

BAD, ATTENTION, GOOD, NEUTRAL = "bad", "attention", "good", "neutral"
MOST_SERIOUS = 3
MAX_SOURCES = 5
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Planning, not problems: the "Plan ahead" and traffic lines cover these unless a policy pack grades them high.
QUANTUM_RULES = frozenset({
    "quantum-vulnerable",
    "quantum-vulnerable-encryption",
    "quantum-vulnerable-key-exchange",
    "quantum-vulnerable-host-key",
    "quantum-reduced",
    "hybrid-key-exchange",
})  # fmt: skip
SOURCE_LABELS = {
    "adcs": "Microsoft certificate services",
    "atalla": "Atalla payment HSMs",
    "aws-kms": "AWS KMS keys",
    "azure-keyvault": "Azure Key Vault",
    "ciphertrust": "CipherTrust Manager",
    "code": "source code",
    "crypto-libs": "crypto libraries in programs",
    "keychain": "macOS keychains",
    "windows-certstore": "Windows certificate stores",
    "ct": "public certificate logs",
    "f5-bigip": "F5 load balancers",
    "files": "key and certificate files",
    "gcp-kms": "Google Cloud KMS keys",
    "keysafe5": "nShield HSM keys",
    "kubernetes": "Kubernetes secrets",
    "netscaler": "NetScaler load balancers",
    "network": "network discovery",
    "pem": "key and certificate files",
    "pkcs11": "HSM keys",
    "ssh": "SSH servers",
    "ike": "VPN gateways",
    "opcua": "OPC UA servers",
    "dependencies": "crypto packages",
    "cbom": "imported CBOMs",
    "terraform": "infrastructure code",
    "capture": "recorded traffic",
    "dtls": "DTLS services",
    "git": "commit signing",
    "github": "GitHub keys",
    "gitlab": "GitLab keys",
    "tls": "TLS connections",
    "vault": "HashiCorp Vault",
    "voltage": "Voltage keys",
}
_REASONS = [
    (r"\b429\b|rate.?limit|too many requests", "the service's request limit was reached"),
    (r"\b40[13]\b|denied|forbidden|unauthori[sz]ed|permission", "access was denied"),
    (r"timed? ?out|refused|unreachable|resolve|connection|\b50[0234]\b", "it could not be reached"),
]


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _line(id_: str, tone: str, title: str, text: str) -> dict[str, str]:
    return {"id": id_, "tone": tone, "title": title, "text": text}


def _top(findings: list[Finding]) -> str:
    """The most serious findings, one per kind: 'Certificate has EXPIRED (a, and 2 more); ...'."""
    kinds: dict[str, list[Finding]] = {}
    for f in sorted(findings, key=lambda f: SEVERITY_RANK.get(f.severity, 9)):
        kinds.setdefault(f.rule_id, []).append(f)
    parts = []
    for fs in list(kinds.values())[:MOST_SERIOUS]:
        more = f", and {len(fs) - 1} more like it" if len(fs) > 1 else ""
        parts.append(f"{fs[0].title} ({fs[0].asset_name}{more})")
    return "; ".join(parts)


def _others(inv: Inventory) -> str:
    """The critical and high findings someone else fixes, said once so they do not bury yours."""
    theirs = [f for f in inv.findings if f.severity in ("critical", "high") and f.fix_owner != "you"]
    if not theirs:
        return ""
    return (f" {_n(len(theirs), 'more is', 'more are')} for a public CA, the OS vendor or a product vendor to fix "
            "(trust-store roots, bundled CA files, provider-managed keys); they are listed apart.")  # fmt: skip


def _now(inv: Inventory, ex: dict[str, Any] | None = None) -> dict[str, str]:
    mine = [f for f in inv.findings if f.fix_owner == "you"]
    urgent = [f for f in mine if f.severity in ("critical", "high")]
    medium = [f for f in mine if f.severity == "medium" and f.rule_id not in QUANTUM_RULES]
    low = [f for f in mine if f.severity == "low" and f.rule_id not in QUANTUM_RULES]
    others = _others(inv)
    if urgent:
        crit = sum(1 for f in urgent if f.severity == "critical")
        counts = " and ".join(x for x in (f"{crit} critical" if crit else "",
                                          f"{len(urgent) - crit} high" if len(urgent) > crit else "") if x)  # fmt: skip
        todo = [s for s in (ex or {}).get("fixes") or [] if s["severity"] in ("critical", "high")]
        places = sum(len(s["places"]) for s in todo) or len(urgent)
        if places < len(urgent):  # several findings on one thing, such as two old libraries in one image
            counts += f" findings, in {_n(len(todo), 'step')}"
        top = _top(urgent)
        if any(s["images"] for s in todo):  # the step says it better than one finding per image
            top = "; ".join(s["title"] for s in todo[:MOST_SERIOUS])
        return _line("now", BAD, f"{_n(places, 'problem')} to fix now",
                     f"{counts}. Most serious: {top}.{others}")  # fmt: skip
    if inv.status == SCAN_FAILED and inv.sources:
        rest = " What follows is from an earlier scan." if inv.assets else ""
        return _line("now", ATTENTION, "Nothing could be checked",
                     f"Every source failed, so this report cannot say if anything needs fixing.{rest}")  # fmt: skip
    scope = "" if inv.status == SCAN_COMPLETE else " in what was scanned"
    if not inv.assets:
        return _line("now", ATTENTION, "Nothing was found", f"No keys, certificates or connections{scope}.")
    if medium:
        return _line("now", ATTENTION, f"Nothing urgent{scope}",
                     f"{_n(len(medium), 'medium problem')} to schedule. First: {_top(medium)}.{others}")  # fmt: skip
    quantum = any(f.severity == "medium" for f in mine)
    besides = ", apart from the quantum planning below" if quantum else ""
    minor = f" {_n(len(low), 'low-priority item is', 'low-priority items are')} in the findings list." if low else ""
    tone = GOOD if inv.status == SCAN_COMPLETE else NEUTRAL
    return _line("now", tone, f"Nothing needs fixing today{scope}",
                 f"No critical, high or medium problems were found{besides}.{minor}{others}")  # fmt: skip


def _plan(ex: dict[str, Any]) -> dict[str, str] | None:
    total, vulnerable = ex["keys_and_certificates"], ex["quantum_vulnerable"]
    hndl, ca = ex["harvest_now_decrypt_later"], ex["quantum_vulnerable_ca_certificates"]
    parts = []
    if vulnerable:
        who = ("The one key or certificate found uses" if total == 1 else
               f"{vulnerable} of {total} keys and certificates {'uses' if vulnerable == 1 else 'use'}")  # fmt: skip
        parts.append(f"{who} RSA, elliptic-curve or similar cryptography, as almost every system does today. A future "
                     "quantum computer could break it, so NIST disallows new use of P-256, Ed25519 and other "
                     "small curves after 2027, and of RSA and larger curves after 2032.")  # fmt: skip
        if hndl:
            first = "one that encrypts" if hndl == 1 else f"{hndl} that encrypt"
            parts.append(f"Start with the {first} data or other keys: data copied today could be read then.")
    if ca:
        parts.append(f"{_n(ca, 'CA certificate')} {'is' if ca == 1 else 'are'} in the same position: replace the ones "
                     "you run; a certificate provider replaces its own.")  # fmt: skip
    if parts:
        return _line("plan", NEUTRAL, "Plan ahead", " ".join(parts))
    if total:
        return _line("plan", GOOD, "Nothing to migrate", "No RSA, elliptic-curve or similar keys or certificates "
                     "were found.")  # fmt: skip
    return None


def _traffic(ex: dict[str, Any]) -> dict[str, str] | None:
    e = ex["endpoints"]
    probed, classical, untested = e["probed"], e["classical"], e["unprobed"]
    safe = probed - classical
    more = f" {_n(untested, 'connection')} could not be tested." if untested else ""
    if not probed:
        return _line("traffic", NEUTRAL, "Traffic", more.strip()) if more else None
    quantum = "traffic against future quantum computers"
    if not classical:
        who = (
            "The one connection checked protects its"
            if probed == 1
            else f"All {probed} connections checked protect their"
        )
        return _line("traffic", GOOD, "Already done", f"{who} {quantum}.{more}")
    if safe:
        protect = "protects its" if safe == 1 else "protect their"
        return _line("traffic", NEUTRAL, "Partly done",
                     f"{safe} of {probed} connections checked {protect} {quantum}. "
                     f"Traffic recorded today on the other {classical} could be read later.{more}")  # fmt: skip
    who = (
        "The one connection checked does not protect its"
        if probed == 1
        else f"None of the {probed} connections checked protects its"
    )
    return _line(
        "traffic", NEUTRAL, "Plan first", f"{who} {quantum} yet, so traffic recorded today could be read later.{more}"
    )


def _why(s: SourceResult) -> str:
    if s.status != SCAN_FAILED:
        return "only partly scanned"
    return next((text for rx, text in _REASONS if re.search(rx, s.error or "", re.I)), "the scan failed")


def _coverage(inv: Inventory) -> dict[str, str] | None:
    if not inv.sources:
        return None
    missed = [s for s in inv.sources if s.status != SCAN_COMPLETE]
    if not missed:
        n = len(inv.sources)
        return _line(
            "coverage", GOOD, "Checked", f"{'The one source' if n == 1 else f'All {n} sources'} scanned in full."
        )
    each = [f"{SOURCE_LABELS.get(s.type, s.type)} ({s.name}): {_why(s)}" for s in missed[:MAX_SOURCES]]
    if len(missed) > MAX_SOURCES:
        each.append(f"and {len(missed) - MAX_SOURCES} more")
    return _line("coverage", ATTENTION, "Not checked", f"{'; '.join(each)}. This report is incomplete.")


def brief(inv: Inventory, ex: dict[str, Any]) -> list[dict[str, str]]:
    """`ex` is the rest of the executive summary. Each line: id, tone (bad/attention/good/neutral), title, text."""
    return [x for x in (_now(inv, ex), _plan(ex), _traffic(ex), _coverage(inv)) if x]
