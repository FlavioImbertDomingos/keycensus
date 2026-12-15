"""`private-key-copied`: one private key found in more than one place.

keycensus.identity already groups records by the SHA-256 of the public key, so a private key file, the
same key in a PKCS#12 file, in a Kubernetes secret on another cluster and in a Java keystore on a second
host are one key pair. Every copy is one more place it can leak from and one more place to clean up when
it is replaced. PCI DSS 3.6.1.4 asks for keys to be stored in the fewest possible locations.

Only private keys count: a certificate or public key is meant to be everywhere. A key whose public half
a collector cannot read (an encrypted PEM file, a locked keystore, a non-exportable HSM key) cannot be
matched, so it never counts as a copy. Each copy gets its own finding, listing the other places, so the
finding shows up in every source that holds one.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..model import KIND_KEY, CryptoAsset, Finding

RULE = "private-key-copied"
SHOW = 6


def _place(a: CryptoAsset) -> tuple[str, str]:
    return a.source, str(a.location or a.native_id)


def findings(assets: Iterable[CryptoAsset], policy, skip: set[str] | None = None) -> list[Finding]:
    if not policy.in_effect(RULE):
        return []
    skip = skip or set()
    by_key: dict[str, list[CryptoAsset]] = {}
    for a in assets:
        if a.kind == KIND_KEY and a.key_type == "private-key" and a.public_key_sha256 and a.id not in skip:
            by_key.setdefault(a.public_key_sha256, []).append(a)
    out: list[Finding] = []
    for copies in by_key.values():
        places = sorted({_place(a) for a in copies})
        if len(places) < 2:
            continue
        in_hsm = sorted({a.source for a in copies if a.hardware_backed})
        for a in copies:
            mine = _place(a)
            others = [p for p in places if p != mine]
            listed = "; ".join(f"{src}: {loc}" for src, loc in others[:SHOW])
            more = f"; and {len(others) - SHOW} more" if len(others) > SHOW else ""
            detail = (f"The private key in {mine[1]} ({mine[0]}) is also in {len(others)} other "
                      f"place{'s' if len(others) > 1 else ''}: {listed}{more}.")  # fmt: skip
            if in_hsm and not a.hardware_backed:
                detail += (f" The same key is in hardware ({', '.join(in_hsm)}), so this copy outside it "
                           "undoes the protection the hardware gives.")  # fmt: skip
            f = Finding(
                rule_id=RULE,
                severity=policy.severity(RULE, "medium"),
                title=f"Private key is stored in {len(places)} places",
                detail=detail,
                remediation=("Keep one copy where the service needs it and delete the rest, or give each host "
                             "or service its own key. When the key is replaced, every copy has to go."),
                asset_id=a.id,
                asset_name=a.name,
                source=a.source,
                controls=["PCI-DSS-4.0:3.6.1.4", "PCI-DSS-4.0:3.6.1"],
            )  # fmt: skip
            kept = policy.finalize(f, a)
            if kept is not None:
                out.append(kept)
    return out
