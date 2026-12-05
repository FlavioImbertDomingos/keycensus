"""Rebuild keycensus/data/chrome-p256-cas.json: the CA keys Chrome stops trusting on 2027-03-15.

    python packaging/chrome/update_p256_cas.py > keycensus/data/chrome-p256-cas.json

Inputs, all public:

* CCADB "All Certificate Records" (v4): every CA certificate with its Chrome status, revocation status,
  validity, subject and authority key identifiers and SHA-256 fingerprint
* CCADB "Public All Intermediate Certs With PEM" and the Chrome Root Store (root_store.certs): the
  certificates themselves, so the key type is read from the certificate, not taken on trust
* ctlogs.dev's list of P-256 CA certificates, used only for the few Chrome-trusted CAs whose certificate is in
  neither of the above (marked "key_from": "ctlogs.dev")

Kept: CA certificates Chrome trusts (CCADB Chrome status "Included" for roots, "Trusted" for subordinate CAs),
not revoked and not expired. Certificates that share a key (cross-signs, re-issues) are one entry, keyed by
the subject key identifier, because Chrome's rule is about the key.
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
from datetime import UTC, date, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CCADB = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
MOZILLA_PEM = "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV"
CHROME_ROOTS = ("https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/"
                "root_store.certs?format=TEXT")  # fmt: skip
CTLOGS = "https://ctlogs.dev/blog/post-quantum-tls-certificates/p256-cas-2026-12-05.csv"
ANNOUNCEMENT = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
TRUSTED = {"Included", "Trusted"}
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


def main() -> None:
    today = datetime.now(UTC).date()
    records = list(csv.DictReader(io.StringIO(get(CCADB).decode("utf-8-sig"))))
    certs: dict[str, x509.Certificate] = {}
    for r in csv.DictReader(io.StringIO(get(MOZILLA_PEM).decode("utf-8-sig"))):
        pem = (r.get("PEM Info") or "").strip().strip("'")
        if pem:
            c = x509.load_pem_x509_certificate(pem.encode())
            certs[c.fingerprint(hashes.SHA256()).hex()] = c
    roots_text = base64.b64decode(get(CHROME_ROOTS)).decode()
    for block in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", roots_text, re.S):
        c = x509.load_pem_x509_certificate(block.encode())
        certs[c.fingerprint(hashes.SHA256()).hex()] = c
    ctlogs = {}
    for r in csv.DictReader(io.StringIO(get(CTLOGS).decode())):
        for fp in r["certificate_sha256"].split(";"):
            ctlogs[fp] = r["spki_sha256"]

    trusted_skis: set[str] = set()
    p256: dict[str, dict] = {}
    for r in records:
        if r["Chrome Status"] not in TRUSTED or r["Revocation Status"] in REVOKED:
            continue
        not_after = ccadb_date(r["Valid To (GMT)"])
        if not_after and not_after < today:
            continue
        ski = b64_to_hex(r["Subject Key Identifier"])
        fp = r["SHA-256 Fingerprint"].lower()
        if ski:
            trusted_skis.add(ski)
        cert = certs.get(fp)
        if cert is not None:
            if not _is_p256(cert):
                continue
            spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)  # fmt: skip
            spki_sha256, key_from = hashlib.sha256(spki).hexdigest(), "certificate"
        elif fp in ctlogs:
            spki_sha256, key_from = ctlogs[fp], "ctlogs.dev"
        else:
            continue
        e = p256.setdefault(ski or fp, {
            "ski": ski, "name": r["Certificate Name"], "owner": r["CA Owner"],
            "subordinate_owner": r["Subordinate CA Owner"] or None,
            "type": "root" if r["Certificate Record Type"].startswith("Root") else "intermediate",
            "spki_sha256": spki_sha256, "key_from": key_from, "not_after": None, "certificates": [],
            "issuer_skis": [],
        })  # fmt: skip
        e["certificates"].append(fp)
        aki = b64_to_hex(r["Authority Key Identifier"])
        if aki and aki != ski and aki not in e["issuer_skis"]:
            e["issuer_skis"].append(aki)
        if not_after and (e["not_after"] is None or not_after.isoformat() > e["not_after"]):
            e["not_after"] = not_after.isoformat()
    # cross-check: every certificate ctlogs.dev lists as P-256 that we could read must have come out P-256
    ours = {fp for e in p256.values() for fp in e["certificates"]}
    readable = [fp for fp in ctlogs if fp in certs]
    disagree = [fp for fp in readable if not _is_p256(certs[fp])]
    print(f"{len(p256)} P-256 CA keys; ctlogs.dev lists {len(ctlogs)} certificates, {len(readable)} readable here, "
          f"{len(disagree)} disagree on the key type, {len(set(readable) - ours)} not kept (not trusted, revoked "
          "or expired per CCADB)", file=sys.stderr)  # fmt: skip
    if disagree:
        raise SystemExit(f"key type disagreement with ctlogs.dev: {disagree}")
    out = {
        "description": "CA keys using ECDSA P-256 that Chrome stops trusting for TLS server authentication",
        "enforcement": "2027-03-15",
        "chrome_version": 164,
        "announcement": ANNOUNCEMENT,
        "as_of": today.isoformat(),
        "sources": [CCADB, MOZILLA_PEM, CHROME_ROOTS.split("?")[0], CTLOGS],
        "p256_cas": sorted(p256.values(), key=lambda e: (e["owner"], e["name"], e["ski"])),
        "chrome_trusted_skis": sorted(trusted_skis),
    }
    # one CA per line, so a refresh reads as a diff of the CAs that changed
    head = {k: v for k, v in out.items() if k not in ("p256_cas", "chrome_trusted_skis")}
    lines = ["{"] + [f"  {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()]
    lines.append('  "p256_cas": [')
    lines += [f"    {json.dumps(e)}," for e in out["p256_cas"]]
    lines[-1] = lines[-1].rstrip(",")
    lines.append("  ],")
    lines.append(f'  "chrome_trusted_skis": {json.dumps(out["chrome_trusted_skis"])}')
    lines.append("}")
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
