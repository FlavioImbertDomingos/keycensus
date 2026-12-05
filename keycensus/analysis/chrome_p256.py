"""Chrome's distrust of ECDSA P-256 CA keys (Chrome 164, 2027-03-15).

From 00:00 UTC on 2027-03-15, Chrome rejects a TLS server certificate when any CA certificate in its chain to a
Chrome Root Store root has an ECDSA P-256 key: roots, subordinate CAs and cross-certificates alike, whenever
the certificate was issued. The server's own key is not affected. This module finds what that touches:

* a certificate whose issuing CA key, or any CA key above it that keycensus can see, is one of the P-256 CA
  keys Chrome trusts today (`keycensus/data/chrome-p256-cas.json`, built from CCADB; matched by key
  identifier or by public key)
* a certificate whose CA is a P-256 CA keycensus found itself (in a file, a Kubernetes secret, the chain a
  TLS server sends) and that chains to a Chrome-trusted CA, which covers CAs that started issuing after the
  list was built
* a publicly trusted P-256 CA certificate held in a file or secret, which every chain it is part of will fail

A private CA (AD CS, an internal root nobody outside trusts) is outside Chrome's rule and gets no finding.
The list is a snapshot with an `as_of` date; packaging/chrome/update_p256_cas.py rebuilds it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import date, datetime
from functools import lru_cache
from importlib import resources
from typing import Any

from ..model import KIND_CERTIFICATE, CryptoAsset, Finding

RULE = "chrome-p256-ca"
ENFORCEMENT = date(2027, 3, 15)
P256 = "P-256"


@lru_cache(maxsize=1)
def data() -> dict[str, Any]:
    return json.loads(resources.files("keycensus.data").joinpath("chrome-p256-cas.json").read_text())


@lru_cache(maxsize=1)
def _index() -> tuple[dict[str, dict], dict[str, dict], frozenset[str]]:
    d = data()
    by_ski = {e["ski"]: e for e in d["p256_cas"] if e.get("ski")}
    by_spki = {e["spki_sha256"]: e for e in d["p256_cas"] if e.get("spki_sha256")}
    return by_ski, by_spki, frozenset(d["chrome_trusted_skis"])


def listed(ski: str | None = None, spki_sha256: str | None = None) -> dict | None:
    """The Chrome-trusted P-256 CA with this key identifier or public key, if any."""
    by_ski, by_spki, _ = _index()
    return (by_ski.get(ski or "") if ski else None) or (by_spki.get(spki_sha256 or "") if spki_sha256 else None)


def _expires(a: CryptoAsset) -> date | None:
    e = a.expires
    return e.date() if isinstance(e, datetime) else e


class _Chains:
    """CA certificates in the inventory, by key identifier, to walk a certificate up to its root."""

    def __init__(self, assets: list[CryptoAsset]):
        self.ca_by_ski: dict[str, CryptoAsset] = {}
        for a in assets:
            ex = a.extra or {}
            if a.kind == KIND_CERTIFICATE and ex.get("is_ca") and ex.get("ski"):
                self.ca_by_ski.setdefault(str(ex["ski"]), a)
        _, _, self.trusted = _index()

    def public_p256_ca(self, a: CryptoAsset) -> dict | None:
        """This CA certificate, when it has a P-256 key and Chrome trusts it (listed, or issued by a trusted CA)."""
        ex = a.extra or {}
        if a.curve != P256 or not ex.get("is_ca"):
            return None
        hit = listed(ex.get("ski"), a.public_key_sha256)
        if hit:
            return {"name": hit["name"], "owner": hit["owner"], "ski": hit["ski"], "listed": True}
        ski, aki = str(ex.get("ski") or ""), str(ex.get("aki") or "")
        if (ski and ski in self.trusted) or (aki and (aki in self.trusted or listed(aki))):
            return {"name": a.name, "owner": None, "ski": ski or None, "listed": False}
        return None

    def p256_above(self, a: CryptoAsset) -> dict | None:
        """The first Chrome-trusted P-256 CA key above this certificate, walking issuer key identifiers."""
        aki = str((a.extra or {}).get("aki") or "")
        seen: set[str] = set()
        while aki and aki not in seen and len(seen) < 8:
            seen.add(aki)
            hit = listed(aki)
            if hit:
                return {"name": hit["name"], "owner": hit["owner"], "ski": hit["ski"], "listed": True}
            issuer = self.ca_by_ski.get(aki)
            if issuer is None:
                return None
            hit2 = self.public_p256_ca(issuer)
            if hit2:
                return hit2
            if issuer.self_signed:
                return None
            aki = str((issuer.extra or {}).get("aki") or "")
        return None


def findings(assets: Iterable[CryptoAsset], policy, skip: set[str] | None = None) -> list[Finding]:
    """`chrome-p256-ca` findings for every certificate Chrome will stop trusting on 2027-03-15."""
    if not policy.in_effect(RULE):
        return []
    assets = [a for a in assets if a.kind == KIND_CERTIFICATE and a.id not in (skip or set())]
    chains = _Chains(assets)
    as_of = data()["as_of"]
    out: list[Finding] = []
    for a in assets:
        ex = a.extra or {}
        if ex.get("is_ca"):
            if ex.get("served_chain_of"):
                continue  # an intermediate a TLS server sent: the finding goes on that server's certificate
            hit = chains.public_p256_ca(a)
            if not hit:
                continue
            title = "Chrome stops trusting this P-256 CA certificate on 2027-03-15"
            detail = (f"{a.name} is a publicly trusted CA certificate with an ECDSA P-256 key. From 2027-03-15 "
                      "(Chrome 164) every server certificate whose chain includes it is rejected.")  # fmt: skip
            remedy = ("Stop deploying this CA certificate in chains and bundles; use the CA's P-384 or RSA "
                      "intermediates instead.")  # fmt: skip
        else:
            hit = chains.p256_above(a)
            if not hit:
                continue
            ca = hit["name"] + (f" ({hit['owner']})" if hit.get("owner") else "")
            exp = _expires(a)
            when = (f" It expires on {exp.isoformat()}, before that date, but a renewal from the same CA will be "
                    "affected." if exp and exp < ENFORCEMENT else "")  # fmt: skip
            how = (f"on Chrome's list of trusted P-256 CA keys (as of {as_of})" if hit.get("listed")
                   else "found in this inventory and issued under a Chrome-trusted CA")  # fmt: skip
            title = "Chrome stops trusting this certificate's chain on 2027-03-15"
            detail = (f"{a.name} chains to {ca}, a CA with an ECDSA P-256 key {how}. From 2027-03-15 (Chrome 164) "
                      f"Chrome rejects certificates whose chain includes a P-256 CA key.{when}")  # fmt: skip
            remedy = ("Reissue the certificate from a chain whose CA keys are P-384 or RSA 3072 or larger (most "
                      "CAs offer one; for ACME clients this is usually a key-type or chain preference), and "
                      "deploy the new intermediate with it. The server's own P-256 key can stay.")  # fmt: skip
        f = Finding(
            rule_id=RULE,
            severity=policy.severity(RULE, "high"),
            title=title,
            detail=detail,
            remediation=remedy,
            asset_id=a.id,
            asset_name=a.name,
            source=a.source,
            controls=["PCI-DSS-4.0:4.2.1", "PCI-DSS-4.0:12.3.3"],
            references=[data()["announcement"]],
        )
        kept = policy.finalize(f, a)
        if kept is not None:
            out.append(kept)
    return out
