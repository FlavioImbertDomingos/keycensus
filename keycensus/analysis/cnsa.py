"""CNSA 2.0: the NSA's Commercial National Security Algorithm Suite, and its dates per kind of system.

`keycensus scan --policy cnsa` turns on `cnsa-not-compliant`, which grades every key, certificate, protocol
endpoint and algorithm in code against two suites, as the NSA's December 2026 advisory "Immediate Actions to
Push Toward Post-Quantum" asks operators to inventory them:

* CNSA 2.0 (the target): ML-KEM-1024, ML-DSA-87, LMS and XMSS (software and firmware signing), AES-256,
  SHA-384 and SHA-512
* CNSA 1.0 (the interim floor): RSA 3072 and larger, ECDH and ECDSA on P-384 (and P-521, which the 2026
  advisory accepts), Diffie-Hellman 3072 and larger, AES-256, SHA-384 and SHA-512

Anything in neither (P-256, X25519, Ed25519, RSA-2048, AES-128, SHA-256, ML-KEM-768, ML-DSA-65, SLH-DSA)
gets a medium finding; CNSA 1.0 algorithms a low one, because they are allowed until the system's
category must use CNSA 2.0 exclusively. From that date both are high.

The dates come from the NSA's CNSA 2.0 advisory and FAQ: each kind of system has a year by which it must use
CNSA 2.0 exclusively, read here as the end of that year. A source declares its kind with
`tags: {cnsa_category: networking}`, an application with `risk: {cnsa_category: web}`; an IKEv2 gateway is
networking equipment; anything else is `general`, which takes the latest date and says it was assumed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date

from ..model import KIND_ALGORITHM, KIND_CERTIFICATE, KIND_KEY, KIND_LIBRARY, KIND_PROTOCOL, CryptoAsset, Finding

RULE = "cnsa-not-compliant"
ADVISORY = "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"
ACQUISITIONS = date(2027, 1, 1)  # CNSA 2.0 required in new national security system acquisitions


@dataclass(frozen=True)
class Category:
    id: str
    label: str
    prefer: int | None  # year by which systems should support and prefer CNSA 2.0
    exclusive: int  # year by which they must use it exclusively

    @property
    def deadline(self) -> date:
        return date(self.exclusive, 12, 31)


CATEGORIES = {c.id: c for c in (
    Category("signing", "software and firmware signing", 2025, 2030),
    Category("web", "web browsers, servers and cloud services", 2025, 2033),
    Category("networking", "traditional networking equipment (VPNs, routers)", 2026, 2030),
    Category("os", "operating systems", 2027, 2033),
    Category("niche", "niche equipment", 2030, 2033),
    Category("custom", "custom applications and legacy equipment", None, 2033),
    Category("general", "systems of no declared category", None, 2033),
)}  # fmt: skip

CNSA2, CNSA1, NOT = "CNSA 2.0", "CNSA 1.0", "neither"
_TLS2 = {"secp384r1mlkem1024", "mlkem1024"}
_TLS1 = {"secp384r1", "secp521r1", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"}
_SSH2 = {"mlkem1024nistp384-sha384"}
_SSH1 = {"ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512"}
_IKE1 = {"ecp384", "ecp521", "modp3072", "modp4096"}
_HASH_OK = {"SHA-384", "SHA-512", "SHA384", "SHA512"}
_HASHES = {
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SHA-512/256",
}


def _worst(states: list[str]) -> str:
    return NOT if NOT in states else CNSA1 if CNSA1 in states else CNSA2


def _key(a: CryptoAsset) -> tuple[str, str, str] | None:
    """(state, what, move to) for a key or certificate's algorithm, or an algorithm the code calls."""
    alg, size, curve = a.algorithm or "", a.key_size or 0, (a.curve or "").upper()
    what = a.display_algorithm
    if (a.extra or {}).get("composite"):
        return NOT, what, "ML-DSA-87"
    if alg == "ML-KEM":
        return (CNSA2, what, "") if size == 1024 else (NOT, what, "ML-KEM-1024")
    if alg == "ML-DSA":
        return (CNSA2, what, "") if size == 87 else (NOT, what, "ML-DSA-87")
    if alg in ("LMS", "XMSS", "HSS", "XMSS^MT"):
        return CNSA2, what, ""
    if alg == "SLH-DSA":
        return NOT, what, "ML-DSA-87, or LMS or XMSS for software and firmware signing"
    if alg == "RSA":
        return (CNSA1, what, "ML-KEM-1024 or ML-DSA-87") if size >= 3072 else (NOT, what, "RSA-3072 now, ML-DSA-87 "
                                                                               "or ML-KEM-1024 next")  # fmt: skip
    if alg == "EC":
        if curve in ("P-384", "SECP384R1", "P-521", "SECP521R1"):
            return CNSA1, what, "ML-DSA-87 or ML-KEM-1024"
        return NOT, what, "P-384 now, ML-DSA-87 or ML-KEM-1024 next"
    if alg == "DH":
        return (CNSA1, what, "ML-KEM-1024") if size >= 3072 else (NOT, what, "ML-KEM-1024")
    if alg in ("Ed25519", "Ed448", "X25519", "X448", "DSA"):
        return NOT, what, "ML-DSA-87 (signatures) or ML-KEM-1024 (key establishment)"
    if alg == "AES":
        if not size:
            return None
        return (CNSA2, what, "") if size == 256 else (NOT, what, "AES-256")
    if alg in ("3DES", "DES", "RC4", "ChaCha20", "Blowfish", "RC2"):
        return NOT, what, "AES-256"
    if alg.upper() in _HASHES:
        return (CNSA2, what, "") if alg.upper() in _HASH_OK else (NOT, what, "SHA-384 or SHA-512")
    return None


def _protocol(a: CryptoAsset) -> tuple[str, list[str], str] | None:
    proto, kex = (a.protocol or "").upper(), (a.key_exchange or "").lower()
    states, issues, move = [], [], []
    if kex:
        if proto in ("TLS", "QUIC"):
            s = CNSA2 if kex in _TLS2 else CNSA1 if kex in _TLS1 else NOT
            fix = "SecP384r1MLKEM1024 or MLKEM1024 (TLS 1.3)"
        elif proto == "SSH":
            s = CNSA2 if kex in _SSH2 else CNSA1 if kex in _SSH1 else NOT
            fix = "mlkem1024nistp384-sha384"
        elif proto == "IKEV2":
            group, *more = kex.split("+")
            s = CNSA2 if "ml-kem-1024" in more or group == "ml-kem-1024" else CNSA1 if group in _IKE1 else NOT
            fix = "ecp384 with ML-KEM-1024 as an additional key exchange (strongSwan: ecp384-ke1_mlkem1024)"
        elif proto == "OPC UA":
            s = CNSA1 if kex == "ecdh-p384" else NOT
            fix = "ECC_nistP384 (CNSA 1.0; OPC UA has no CNSA 2.0 policy yet)"
        elif proto == "WIREGUARD":
            s = NOT
            fix = "IKEv2 with ecp384 and ML-KEM-1024 (WireGuard is fixed to Curve25519 and ChaCha20-Poly1305)"
        else:
            return None
        states.append(s)
        if s != CNSA2:
            issues.append(f"key exchange {a.key_exchange} ({s if s == CNSA1 else 'in neither suite'})")
            move.append(fix)
    for c in (a.cipher_suites or []) if proto != "OPC UA" else []:
        u = c.upper().replace("-", "_")
        if any(x in u for x in ("AES_128", "CHACHA20", "3DES", "RC4", "_DES_", "AES_GCM_16_128", "AES_CBC_128")) or \
                u.startswith(("DES", "3DES", "HMAC_SHA1", "HMAC_MD5", "HMAC_SHA2_256")):  # fmt: skip
            states.append(NOT)
            issues.append(c)
    if any(i in (a.cipher_suites or []) for i in issues):
        move.append("AES-256 with SHA-384")
    if not states:
        return None
    return _worst(states), issues, "; ".join(move)


def status(a: CryptoAsset) -> tuple[str, list[str], str] | None:
    """(state, what is not CNSA 2.0, what to move to) for one asset, or None when CNSA says nothing about it."""
    if a.kind == KIND_LIBRARY or (a.kind == KIND_ALGORITHM and (a.extra or {}).get("only_in_tests")):
        return None
    if a.kind == KIND_PROTOCOL:
        return _protocol(a)
    if a.kind not in (KIND_KEY, KIND_CERTIFICATE, KIND_ALGORITHM):
        return None
    k = _key(a)
    if k is None:
        return None
    state, what, move = k
    issues = [what] if state != CNSA2 else []
    if a.kind == KIND_CERTIFICATE and a.signature_hash and a.signature_hash.upper().replace("-", "") not in (
            "SHA384", "SHA512"):  # fmt: skip
        state = NOT
        issues.append(f"signed with {a.signature_hash}")
        move = (move + "; " if move else "") + "a signature with SHA-384 or SHA-512"
    return state, issues, move


def category(a: CryptoAsset, app_categories: dict[str, str] | None = None) -> tuple[Category, bool]:
    """The asset's CNSA 2.0 category and whether it was declared (a source tag or an application)."""
    tag = str((a.tags or {}).get("cnsa_category") or "").lower()
    if tag in CATEGORIES:
        return CATEGORIES[tag], True
    declared = [CATEGORIES[app_categories[n]] for n in (a.applications or [])
                if app_categories and app_categories.get(n) in CATEGORIES]  # fmt: skip
    if declared:
        return min(declared, key=lambda c: c.exclusive), True
    if a.kind == KIND_PROTOCOL and (a.protocol or "").upper() == "IKEV2":
        return CATEGORIES["networking"], True
    return CATEGORIES["general"], False


def findings(assets: Iterable[CryptoAsset], policy, skip: set[str] | None = None,
             app_categories: dict[str, str] | None = None) -> list[Finding]:  # fmt: skip
    if not policy.in_effect(RULE):
        return []
    today = policy.as_of
    out: list[Finding] = []
    for a in assets:
        if a.id in (skip or set()):
            continue
        st = status(a)
        if st is None or st[0] == CNSA2:
            continue
        state, issues, move = st
        cat, declared = category(a, app_categories)
        late = today > cat.deadline
        sev = "high" if late else policy.severity(RULE, "medium") if state == NOT else "low"
        when = f"CNSA 2.0 only after {cat.exclusive}" if not late else f"CNSA 2.0 only since the end of {cat.exclusive}"
        title = (f"Not CNSA 2.0 ({', '.join(issues)}): {cat.label}, {when}" if state == NOT else
                 f"CNSA 1.0, not yet CNSA 2.0 ({', '.join(issues)}): {cat.label}, {when}")  # fmt: skip
        assumed = "" if declared else (" The category is assumed: declare it with `tags: {cnsa_category: ...}` on "
                                       "the source or `cnsa_category` in the application's risk block.")  # fmt: skip
        detail = (f"{a.name} uses {', '.join(issues)}. "
                  + ("That is in neither CNSA suite: not CNSA 2.0, and below the CNSA 1.0 floor (RSA 3072, P-384, "
                     "AES-256, SHA-384). " if state == NOT else
                     "That is CNSA 1.0, allowed until CNSA 2.0 must be used exclusively. ")
                  + f"For {cat.label}, the NSA's CNSA 2.0 advisory sets exclusive use of CNSA 2.0 by {cat.exclusive}"
                  + (f" (support and prefer it from {cat.prefer})" if cat.prefer else "")
                  + f"; new national security system acquisitions need CNSA 2.0 from {ACQUISITIONS.isoformat()}."
                  + assumed)  # fmt: skip
        f = Finding(rule_id=RULE, severity=sev, title=title, detail=detail,
                    remediation=f"Move to {move}." if move else "Move to the CNSA 2.0 algorithms.",
                    asset_id=a.id, asset_name=a.name, source=a.source, controls=["CNSA-2.0"],
                    references=[ADVISORY])  # fmt: skip
        kept = policy.finalize(f, a)
        if kept is not None:
            out.append(kept)
    return out


def refresh(inv, policy) -> None:
    """After applications are linked: grade again with the categories they declare."""
    cats = {app.name: str((app.risk or {}).get("cnsa_category") or "").lower() for app in inv.applications}
    if not policy.in_effect(RULE) or not any(cats.values()):
        return
    from .fix_owner import annotate  # noqa: PLC0415
    from .policy import public_halves  # noqa: PLC0415

    assets = inv.assets
    new = findings(assets, policy, public_halves(assets), cats)
    annotate(new, assets)
    inv.findings = [f for f in inv.findings if f.rule_id != RULE] + new
