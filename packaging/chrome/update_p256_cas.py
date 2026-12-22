"""Rebuild keycensus/data/chrome-p256-cas.json: the publicly trusted P-256 CA keys that Windows, Chrome, Edge,
Firefox and Apple stop trusting in early 2027, and which root program trusts each.

    python packaging/chrome/update_p256_cas.py > keycensus/data/chrome-p256-cas.json

Inputs, all public:

* CCADB "All Certificate Records" (v4): every CA certificate with its Chrome status, revocation status,
  validity, subject and authority key identifiers and SHA-256 fingerprint
* CCADB "Public All Intermediate Certs With PEM" and the Chrome Root Store (root_store.certs): the
  certificates themselves, so the key type is read from the certificate, not taken on trust
* Mozilla's and Microsoft's included-root reports with PEM, for roots outside the Chrome Root Store (if a
  report cannot be fetched the run says so and goes on)
* ctlogs.dev's list of P-256 CA certificates, used only for the few trusted CAs whose certificate is in
  none of the above (marked "key_from": "ctlogs.dev")
* CCADB's own "Public Key Algorithm" column, for what is left (marked "key_from": "ccadb")

Kept: CA certificates that at least one of the Chrome, Microsoft, Mozilla and Apple root programs trusts
(CCADB status "Included" for roots, "Trusted" for subordinate CAs, and Microsoft's "NotBefore", whose roots
still anchor older certificates), not revoked and not expired. Each entry
lists those programs in "programs". Certificates that share a key (cross-signs, re-issues) are one entry,
keyed by the subject key identifier, because the rules are about the key.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import sys
import urllib.request
import warnings
from datetime import UTC, date, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CCADB = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
MOZILLA_PEM = "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV"
CHROME_ROOTS = ("https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/"
                "root_store.certs?format=TEXT")  # fmt: skip
ROOT_PEMS = ("https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV",
             "https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSVPEM")  # fmt: skip
CTLOGS = "https://ctlogs.dev/blog/post-quantum-tls-certificates/p256-cas-2026-12-05.csv"
ANNOUNCEMENT = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
TRUSTED = {"Included", "Trusted"}
# Microsoft's NotBefore: the root still anchors certificates issued before its cutoff, so it is still trusted
# for chains that exist today, and Windows' removal of P-256 roots reaches it too.
TRUSTED_BY = {"microsoft": TRUSTED | {"NotBefore"}}
PROGRAMS = {"chrome": "Chrome Status", "microsoft": "Microsoft Status", "mozilla": "Mozilla Status",
            "apple": "Apple Status"}  # fmt: skip
REVOKED = {"Revoked", "Parent Cert Revoked"}


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "keycensus-update-p256-cas/1"})
    with urllib.request.urlopen(req, timeout=180) as r:  # noqa: S310 (fixed https URLs above)
        return r.read()


def b64_to_hex(v: str) -> str:
    return base64.b64decode(v).hex() if v else ""


def _is_p256(cert: x509.Certificate) -> bool:
    key = cert.public_key()
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"


def ccadb_date(v: str) -> date | None:
    try:
        return datetime.strptime(v.strip(), "%Y.%m.%d").date()
    except ValueError:
        return None


def _pems(text: str, certs: dict[str, x509.Certificate]) -> None:
    for block in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S):
        try:
            c = x509.load_pem_x509_certificate(re.sub(r"[ \t'\"]*\n[ \t'\"]*", "\n", block).encode())
        except ValueError:
            continue
        certs[c.fingerprint(hashes.SHA256()).hex()] = c


def _ccadb_says_p256(r: dict) -> bool:
    alg = (r.get("Public Key Algorithm") or "").lower().replace(" ", "").replace("-", "")
    return ("ec" in alg or "ecdsa" in alg) and ("p256" in alg or "secp256r1" in alg or "prime256v1" in alg)


def main() -> None:
    # CCADB holds a few old certificates with a serial that is not positive; they are read, not trusted here
    warnings.filterwarnings("ignore", message="Parsed a serial number which wasn't positive")
    today = datetime.now(UTC).date()
    records = list(csv.DictReader(io.StringIO(get(CCADB).decode("utf-8-sig"))))
    missing = [c for c in PROGRAMS.values() if records and c not in records[0]]
    if missing:
        raise SystemExit(f"CCADB has no column {missing}; its columns are: {list(records[0])}")
    for prog, col in PROGRAMS.items():
        seen: dict[str, int] = {}
        for r in records:
            seen[r[col]] = seen.get(r[col], 0) + 1
        print(f"{prog}: {dict(sorted(seen.items(), key=lambda kv: -kv[1]))}", file=sys.stderr)
    certs: dict[str, x509.Certificate] = {}
    for r in csv.DictReader(io.StringIO(get(MOZILLA_PEM).decode("utf-8-sig"))):
        pem = (r.get("PEM Info") or "").strip().strip("'")
        if pem:
            c = x509.load_pem_x509_certificate(pem.encode())
            certs[c.fingerprint(hashes.SHA256()).hex()] = c
    _pems(base64.b64decode(get(CHROME_ROOTS)).decode(), certs)
    for url in ROOT_PEMS:
        try:
            _pems(get(url).decode("utf-8-sig", errors="replace"), certs)
        except OSError as exc:
            print(f"skipped {url}: {exc}", file=sys.stderr)
    ctlogs = {}
    for r in csv.DictReader(io.StringIO(get(CTLOGS).decode())):
        for fp in r["certificate_sha256"].split(";"):
            ctlogs[fp] = r["spki_sha256"]

    trusted_skis: dict[str, set[str]] = {p: set() for p in PROGRAMS}
    p256: dict[str, dict] = {}
    for r in records:
        progs = [p for p, col in PROGRAMS.items() if r[col] in TRUSTED_BY.get(p, TRUSTED)]
        if not progs or r["Revocation Status"] in REVOKED:
            continue
        not_after = ccadb_date(r["Valid To (GMT)"])
        if not_after and not_after < today:
            continue
        ski = b64_to_hex(r["Subject Key Identifier"])
        fp = r["SHA-256 Fingerprint"].lower()
        for p in progs:
            if ski:
                trusted_skis[p].add(ski)
        cert = certs.get(fp)
        if cert is not None:
            if not _is_p256(cert):
                continue
            spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)  # fmt: skip
            spki_sha256, key_from = hashlib.sha256(spki).hexdigest(), "certificate"
        elif fp in ctlogs:
            spki_sha256, key_from = ctlogs[fp], "ctlogs.dev"
        elif _ccadb_says_p256(r):
            spki_sha256, key_from = None, "ccadb"
        else:
            continue
        e = p256.setdefault(ski or fp, {
            "ski": ski, "name": r["Certificate Name"], "owner": r["CA Owner"],
            "subordinate_owner": r["Subordinate CA Owner"] or None,
            "type": "root" if r["Certificate Record Type"].startswith("Root") else "intermediate",
            "spki_sha256": spki_sha256, "key_from": key_from, "not_after": None, "certificates": [],
            "issuer_skis": [], "programs": [],
        })  # fmt: skip
        e["certificates"].append(fp)
        e["programs"] = [p for p in PROGRAMS if p in e["programs"] or p in progs]
        aki = b64_to_hex(r["Authority Key Identifier"])
        if aki and aki != ski and aki not in e["issuer_skis"]:
            e["issuer_skis"].append(aki)
        if not_after and (e["not_after"] is None or not_after.isoformat() > e["not_after"]):
            e["not_after"] = not_after.isoformat()
    # cross-check: every certificate ctlogs.dev lists as P-256 that we could read must have come out P-256
    ours = {fp for e in p256.values() for fp in e["certificates"]}
    readable = [fp for fp in ctlogs if fp in certs]
    disagree = [fp for fp in readable if not _is_p256(certs[fp])]
    by_prog = {p: sum(p in e["programs"] for e in p256.values()) for p in PROGRAMS}
    roots = {p: sum(p in e["programs"] and e["type"] == "root" for e in p256.values()) for p in PROGRAMS}
    for e in sorted(p256.values(), key=lambda e: e["name"]):
        if e["type"] == "root":
            print(f"P-256 root: {e['name']} ({e['owner']}): {', '.join(e['programs'])}", file=sys.stderr)
    print(f"{len(p256)} P-256 CA keys, by program {by_prog}, roots {roots}; "
          f"{sum(e['key_from'] == 'ccadb' for e in p256.values())} known from CCADB's key column only; "
          f"ctlogs.dev lists {len(ctlogs)} certificates, {len(readable)} readable here, {len(disagree)} disagree "
          f"on the key type, {len(set(readable) - ours)} not kept (not trusted, revoked or expired per CCADB)",
          file=sys.stderr)  # fmt: skip
    if disagree:
        raise SystemExit(f"key type disagreement with ctlogs.dev: {disagree}")
    if not roots["microsoft"]:
        print("warning: no P-256 root in Microsoft's program was found, though Windows is removing five on "
              "2027-02-23: their certificates were in no PEM report and CCADB's key column did not say P-256",
              file=sys.stderr)  # fmt: skip
    out = {
        "description": "Publicly trusted CA keys using ECDSA P-256, and the root programs that trust each",
        "enforcement": "2027-03-15",
        "chrome_version": 164,
        "announcement": ANNOUNCEMENT,
        "as_of": today.isoformat(),
        "programs": list(PROGRAMS),
        "sources": [CCADB, MOZILLA_PEM, CHROME_ROOTS.split("?")[0], *ROOT_PEMS, CTLOGS],
        "p256_cas": sorted(p256.values(), key=lambda e: (e["owner"], e["name"], e["ski"])),
        "trusted_skis": {p: sorted(v) for p, v in trusted_skis.items()},
    }
    # one CA per line, so a refresh reads as a diff of the CAs that changed
    head = {k: v for k, v in out.items() if k not in ("p256_cas", "trusted_skis")}
    lines = ["{"] + [f"  {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()]
    lines.append('  "p256_cas": [')
    lines += [f"    {json.dumps(e)}," for e in out["p256_cas"]]
    lines[-1] = lines[-1].rstrip(",")
    lines.append("  ],")
    lines.append('  "trusted_skis": {')
    lines += [f"    {json.dumps(p)}: {json.dumps(v)}," for p, v in out["trusted_skis"].items()]
    lines[-1] = lines[-1].rstrip(",")
    lines.append("  }")
    lines.append("}")
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
