"""The distrust of ECDSA P-256 CA keys by Windows, Chrome, Edge, Firefox and Apple (February and March 2027).

Each root program announced its own rule in December 2026:

* Windows (Microsoft Trusted Root Program): removes trust in P-256 root certificates on 2027-02-23
* Chrome 164 and later: from 00:00 UTC on 2027-03-15, rejects a TLS server certificate when any CA certificate
  in its chain to a Chrome Root Store root has a P-256 key
* Edge, and apps built on WebView2 (Microsoft's root store): the same rule as Chrome, by 2027-03-15
* Firefox (Mozilla's root store): from 2027-03-15 no longer trusts intermediate or root certificates with a
  P-256 key in publicly trusted chains
* Apple (Safari, iOS and macOS apps): on 2027-03-15 blocks every CA certificate in the Apple Root Program with
  a P-256 key, for every trust purpose

The server's own key is not affected by any of them. This module finds, for each certificate, the P-256 CA
keys in its chain that keycensus can see and which root programs trust them, and from that which clients
reject the chain and on what date:

* a certificate whose issuing CA key, or any CA key above it, is a P-256 CA key one of the programs trusts
  today (`keycensus/data/chrome-p256-cas.json`, built from CCADB; matched by key identifier or public key)
* a certificate whose CA is a P-256 CA keycensus found itself (in a file, a store, a Kubernetes secret, the
  chain a TLS server sends) and that a program trusts through its issuer, which covers CAs newer than the list
* a publicly trusted P-256 CA certificate held in a file, a store or a secret

A private CA (AD CS, an internal root nobody outside trusts) is outside every program's rule and gets no
`chrome-p256-ca` finding. A private P-256 root in a Windows root store gets `p256-private-root` (info), since
Microsoft has not said whether Windows' change reaches roots outside its program. The rule id keeps Chrome's
name, which was first, so policy packs and baselines that name it keep working.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from importlib import resources
from typing import Any

from ..model import KIND_CERTIFICATE, CryptoAsset, Finding

RULE = "chrome-p256-ca"
PRIVATE_RULE = "p256-private-root"
P256 = "P-256"
ENFORCEMENT = date(2027, 3, 15)  # Chrome's date, kept for callers that only know Chrome
EDGE_BLOG = "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/"


@dataclass(frozen=True)
class Client:
    id: str
    label: str
    when: date
    program: str  # the CCADB root program whose trust decides it: chrome, microsoft, mozilla, apple
    roots_only: bool
    reference: str


CLIENTS = (
    Client("windows", "Windows", date(2027, 2, 23), "microsoft", True, EDGE_BLOG),
    Client("chrome", "Chrome", date(2027, 3, 15), "chrome", False,
           "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"),
    Client("edge", "Edge (and WebView2 apps)", date(2027, 3, 15), "microsoft", False, EDGE_BLOG),
    Client("firefox", "Firefox", date(2027, 3, 15), "mozilla", False,
           "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c"),
    Client("apple", "Apple (Safari, iOS and macOS apps)", date(2027, 3, 15), "apple", False,
           "https://github.com/apple/apple-root-program/blob/main/policy.md"),
)  # fmt: skip
PROGRAMS = ("chrome", "microsoft", "mozilla", "apple")
ROOT_STORES = {"root", "authroot", "localmachine\\root", "localmachine\\authroot", "currentuser\\root"}


@lru_cache(maxsize=1)
def data() -> dict[str, Any]:
    d = json.loads(resources.files("keycensus.data").joinpath("chrome-p256-cas.json").read_text(encoding="utf-8"))
    if "trusted_skis" not in d:  # a list built before the other programs were added: Chrome only
        d["trusted_skis"] = {"chrome": d.pop("chrome_trusted_skis", [])}
    d.setdefault("programs", sorted(d["trusted_skis"]))
    for e in d["p256_cas"]:
        e.setdefault("programs", ["chrome"])
    return d


@lru_cache(maxsize=1)
def _index() -> tuple[dict[str, dict], dict[str, dict], dict[str, frozenset[str]]]:
    d = data()
    by_ski = {e["ski"]: e for e in d["p256_cas"] if e.get("ski")}
    by_spki = {e["spki_sha256"]: e for e in d["p256_cas"] if e.get("spki_sha256")}
    return by_ski, by_spki, {p: frozenset(v) for p, v in d["trusted_skis"].items()}


def trusted(program: str) -> frozenset[str]:
    """Key identifiers of every CA the program trusts, P-256 or not."""
    return _index()[2].get(program, frozenset())


def listed(ski: str | None = None, spki_sha256: str | None = None) -> dict | None:
    """The publicly trusted P-256 CA with this key identifier or public key, if any."""
    by_ski, by_spki, _ = _index()
    return (by_ski.get(ski or "") if ski else None) or (by_spki.get(spki_sha256 or "") if spki_sha256 else None)


def programs_trusting(*skis: str) -> list[str]:
    return [p for p in PROGRAMS if any(s and s in trusted(p) for s in skis)]


def clients_for(hits: list[dict]) -> list[Client]:
    """The clients that reject a chain holding these P-256 CA keys, earliest first."""
    out = [c for c in CLIENTS
           if any(c.program in h["programs"] and (h["type"] == "root" or not c.roots_only) for h in hits)]  # fmt: skip
    return sorted(out, key=lambda c: (c.when, CLIENTS.index(c)))


def schedule(clients: list[Client]) -> str:
    """'Windows on 2027-02-23; Chrome, Edge and WebView2 apps and Firefox on 2027-03-15'."""
    by_date: dict[date, list[str]] = {}
    for c in clients:
        by_date.setdefault(c.when, []).append(c.label)
    parts = []
    for when, labels in sorted(by_date.items()):
        names = labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]
        parts.append(f"{names} on {when.isoformat()}")
    return "; ".join(parts)


def _expires(a: CryptoAsset) -> date | None:
    e = a.expires
    return e.date() if isinstance(e, datetime) else e


def _hit(e: dict) -> dict:
    return {"name": e["name"], "owner": e["owner"], "ski": e["ski"], "listed": True, "type": e["type"],
            "programs": list(e.get("programs") or ["chrome"])}  # fmt: skip


class _Chains:
    """CA certificates in the inventory, by key identifier, to walk a certificate up to its root."""

    def __init__(self, assets: list[CryptoAsset]):
        self.ca_by_ski: dict[str, CryptoAsset] = {}
        for a in assets:
            ex = a.extra or {}
            if a.kind == KIND_CERTIFICATE and ex.get("is_ca") and ex.get("ski"):
                self.ca_by_ski.setdefault(str(ex["ski"]), a)

    def public_p256_ca(self, a: CryptoAsset) -> dict | None:
        """This CA certificate, when it has a P-256 key and a root program trusts it (listed, or through its
        issuer)."""
        ex = a.extra or {}
        if a.curve != P256 or not ex.get("is_ca"):
            return None
        hit = listed(ex.get("ski"), a.public_key_sha256)
        if hit:
            return _hit(hit)
        ski, aki = str(ex.get("ski") or ""), str(ex.get("aki") or "")
        progs = programs_trusting(ski, aki)
        if not progs and aki and listed(aki):
            progs = list(listed(aki).get("programs") or [])
        if progs:
            kind = "root" if a.self_signed else "intermediate"
            return {"name": a.name, "owner": None, "ski": ski or None, "listed": False, "type": kind,
                    "programs": progs}  # fmt: skip
        return None

    def p256_above(self, a: CryptoAsset) -> list[dict]:
        """Every publicly trusted P-256 CA key above this certificate that keycensus can see, nearest first,
        walking issuer key identifiers through the inventory and the list."""
        aki = str((a.extra or {}).get("aki") or "")
        seen: set[str] = set()
        hits: list[dict] = []
        while aki and aki not in seen and len(seen) < 8:
            seen.add(aki)
            entry, issuer = listed(aki), self.ca_by_ski.get(aki)
            if entry:
                hits.append(_hit(entry))
            elif issuer is not None:
                h = self.public_p256_ca(issuer)
                if h:
                    hits.append(h)
            if issuer is not None:
                if issuer.self_signed:
                    break
                aki = str((issuer.extra or {}).get("aki") or "")
            elif entry and entry["type"] != "root" and entry.get("issuer_skis"):
                aki = entry["issuer_skis"][0]
            else:
                break
        return hits


def _severity(policy, clients: list[Client]) -> str:
    """The pack's severity (high, critical from 2027-03-15 by default); critical from the earliest client date."""
    sev = policy.severity(RULE, "high")
    if sev == "high" and clients and policy.as_of >= clients[0].when:
        return "critical"  # Windows' date comes before the pack's schedule; a pack that re-grades the rule wins
    return sev


def _refs(clients: list[Client]) -> list[str]:
    out: list[str] = []
    for c in clients:
        if c.reference not in out:
            out.append(c.reference)
    return out


def _not_known() -> str:
    """A note when the list does not yet carry every program's trust (a list built before they were added)."""
    missing = [p for p in PROGRAMS if p not in data()["programs"]]
    if not missing:
        return ""
    return (f" The list of P-256 CAs does not yet say which CAs the {', '.join(missing)} root programs trust; "
            "rebuild it with packaging/chrome/update_p256_cas.py to see every client.")  # fmt: skip


def findings(assets: Iterable[CryptoAsset], policy, skip: set[str] | None = None) -> list[Finding]:
    """`chrome-p256-ca` findings for every certificate that a root program stops trusting in early 2027, and
    `p256-private-root` for private P-256 roots in a Windows root store."""
    assets = [a for a in assets if a.kind == KIND_CERTIFICATE and a.id not in (skip or set())]
    if not assets:
        return []
    chains = _Chains(assets)
    as_of = data()["as_of"]
    out: list[Finding] = []
    below: dict[str, int] = {}  # P-256 CA key identifier -> certificates in the inventory that chain to it
    leaves: list[tuple[CryptoAsset, list[dict]]] = []
    for a in assets:
        if (a.extra or {}).get("is_ca"):
            continue
        hits = chains.p256_above(a)
        for h in hits:
            if h.get("ski"):
                below[h["ski"]] = below.get(h["ski"], 0) + 1
        if hits:
            leaves.append((a, hits))

    def emit(rule: str, a: CryptoAsset, sev: str, title: str, detail: str, remedy: str, refs: list[str]):
        f = Finding(rule_id=rule, severity=sev, title=title, detail=detail, remediation=remedy, asset_id=a.id,
                    asset_name=a.name, source=a.source, controls=["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"],
                    references=refs)  # fmt: skip
        kept = policy.finalize(f, a)
        if kept is not None:
            out.append(kept)

    if policy.in_effect(RULE):
        for a in assets:
            ex = a.extra or {}
            if not ex.get("is_ca") or ex.get("served_chain_of"):
                continue  # leaves below; an intermediate a TLS server sent: the finding goes on the server's cert
            hit = chains.public_p256_ca(a)
            clients = clients_for([hit]) if hit else []
            if not clients:
                continue
            what = "root" if hit["type"] == "root" else "CA certificate"
            n = below.get(hit.get("ski") or "", 0)
            under = f" {n} certificate(s) in this inventory chain to it." if n else ""
            emit(RULE, a, _severity(policy, clients),
                 f"P-256 {what} no longer trusted: {schedule(clients)}",
                 f"{a.name} is a publicly trusted {what} with an ECDSA P-256 key. Every certificate whose chain "
                 f"includes it is rejected by {schedule(clients)}.{under}{_not_known()}",
                 "Stop deploying this CA certificate in chains and bundles; use the CA's P-384 or RSA "
                 "intermediates and roots instead. A root that Windows or Apple ships is removed by their own "
                 "updates; what you have to change is the certificates issued under it.",
                 _refs(clients))  # fmt: skip
        for a, hits in leaves:
            clients = clients_for(hits)
            if not clients:
                continue
            first = hits[0]
            ca = first["name"] + (f" ({first['owner']})" if first.get("owner") else "")
            more = [h["name"] for h in hits[1:]]
            also = f" Above it, {', '.join(more)} also has a P-256 key." if more else ""
            exp = _expires(a)
            when = (f" It expires on {exp.isoformat()}, before that date, but a renewal from the same CA will be "
                    "affected." if exp and exp < clients[0].when else "")  # fmt: skip
            how = (f"on the list of publicly trusted P-256 CA keys (as of {as_of})" if first.get("listed")
                   else "found in this inventory and issued under a publicly trusted CA")  # fmt: skip
            emit(RULE, a, _severity(policy, clients),
                 f"Chain no longer trusted: {schedule(clients)}",
                 f"{a.name} chains to {ca}, a CA with an ECDSA P-256 key {how}.{also} The chain is rejected by "
                 f"{schedule(clients)}.{when}{_not_known()}",
                 "Reissue the certificate from a chain whose CA keys are P-384 or RSA 3072 or larger (most "
                 "CAs offer one; for ACME clients this is usually a key-type or chain preference), and "
                 "deploy the new intermediate with it. These programs still accept a P-256 key in the "
                 "server certificate itself, but NIST disallows new signatures with one after 2027.",
                 _refs(clients))  # fmt: skip

    if policy.in_effect(PRIVATE_RULE):
        for a in assets:
            ex = a.extra or {}
            store = str(ex.get("store") or "").lower()
            if (a.source_type != "windows-certstore" or store not in ROOT_STORES or a.curve != P256
                    or not ex.get("is_ca") or not a.self_signed or chains.public_p256_ca(a)):  # fmt: skip
                continue
            emit(PRIVATE_RULE, a, policy.severity(PRIVATE_RULE, "info"),
                 "Private P-256 root in a Windows root store",
                 f"{a.name} is a P-256 root in {ex.get('store')} that no public root program trusts. Windows "
                 "removes trust in P-256 roots of the Microsoft Trusted Root Program on 2027-02-23; Microsoft "
                 "has not said whether roots added by Group Policy or by hand are affected.",
                 "Plan a P-384 or RSA 3072 root for this PKI, and test a Windows client after the 2027-02-23 "
                 "update before relying on this root.",
                 [EDGE_BLOG])  # fmt: skip
    return out
