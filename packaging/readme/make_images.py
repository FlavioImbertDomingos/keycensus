"""Rebuild the README images from a sample estate: the report screenshot and the spinning 3D map.

    pip install playwright && python -m playwright install chromium     # once
    python packaging/readme/make_images.py

Writes docs/img/report.png, findings.png, observed-use.png and keycensus-3d.gif (ffmpeg needed for the GIF).
The estate is sample data: files made here with `cryptography` and read by the real `pem` and `code`
collectors, plus key store records shaped like the cloud collectors' output, and the recorded audit logs from
tests/fixtures/usage.
"""

from __future__ import annotations

import datetime as dt
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from keycensus.analysis import chrome_p256  # noqa: E402
from keycensus.analysis.policy import Policy, evaluate  # noqa: E402
from keycensus.collectors import build  # noqa: E402
from keycensus.config import SourceConfig  # noqa: E402
from keycensus.exporters import html_report  # noqa: E402
from keycensus.linking import apply as link_apply  # noqa: E402
from keycensus.model import KIND_PROTOCOL, CryptoAsset, Inventory, SourceResult, utcnow  # noqa: E402
from keycensus.usage import apply as usage_apply  # noqa: E402

NOW = utcnow()
LOGS = ROOT / "tests" / "fixtures" / "usage"
OUT = ROOT / "docs" / "img"


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Demo Bank")])  # fmt: skip


def _cert(cn, key, signer, issuer_cn, days, ca=False, aki=None, back=30):
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer_cn)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=back))
         .not_valid_after(NOW + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))  # fmt: skip
    if aki:
        b = b.add_extension(x509.AuthorityKeyIdentifier(bytes.fromhex(aki), None, None), critical=False)
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    return b.sign(signer, hashes.SHA256())


def _pem(path, cert):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def files_estate(d: Path) -> None:
    we1 = next(e for e in chrome_p256.data()["p256_cas"] if e["name"] == "WE1")["ski"]
    p256 = lambda: ec.generate_private_key(ec.SECP256R1())  # noqa: E731
    _pem(d / "shop.pem", _cert("shop.demobank.example", p256(), p256(), "WE1", 80, aki=we1))
    _pem(d / "api.pem", _cert("api.demobank.example", p256(), p256(), "WE1", 60, aki=we1))
    r1024 = rsa.generate_private_key(65537, 1024)
    _pem(d / "legacy-vpn.pem", _cert("vpn.demobank.example", r1024, r1024, "vpn.demobank.example", 400))
    rk = rsa.generate_private_key(65537, 2048)
    _pem(d / "intranet.pem", _cert("intranet.demobank.example", rk, rk, "Demo Bank Issuing CA", 9))
    old = rsa.generate_private_key(65537, 2048)
    _pem(d / "expired.pem", _cert("reports.demobank.example", old, old, "Demo Bank Issuing CA", -12, back=400))
    k = rsa.generate_private_key(65537, 2048)
    (d / "orphan.key").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))  # fmt: skip


def store(source, source_type, name, native_id, **kw):
    kw.setdefault("state", "active")
    return CryptoAsset(source=source, source_type=source_type, name=name, native_id=native_id,
                       kind=kw.pop("kind", "key"), location=kw.pop("location", native_id), **kw)  # fmt: skip


def key_stores() -> list[SourceResult]:
    days = lambda n: NOW - dt.timedelta(days=n)  # noqa: E731
    role = "arn:aws:iam::111122223333:role/"
    arn = "arn:aws:kms:eu-west-1:111122223333:key/"
    aws = [
        store("aws-prod", "aws-kms", "payments", arn + "1234abcd-12ab-34cd-56ef-1234567890ab", algorithm="AES",
              key_size=256, key_type="secret-key", purposes=["encrypt", "decrypt"], created=days(200),
              hardware_backed=True, extra={"rotation_enabled": True},
              used_by=[{"type": "principal", "id": role + "payments-api", "via": "grant:s3"},
                       {"type": "principal", "id": role + "old-batch", "via": "key-policy:Allow"}]),
        store("aws-prod", "aws-kms", "statements-archive", arn + "idle-0000", algorithm="AES", key_size=256,
              key_type="secret-key", purposes=["encrypt"], created=days(1100), hardware_backed=True,
              extra={"rotation_enabled": False}, used_by=[{"type": "principal", "id": role + "payments-api",
                                                            "via": "key-policy:Allow"}]),
    ]  # fmt: skip
    vault = [
        store("vault-prod", "vault", "payments", "transit/keys/payments", algorithm="AES", key_size=256,
              key_type="secret-key", purposes=["encrypt", "decrypt"], created=days(120), exportable=False,
              used_by=[{"type": "policy", "id": "payments-transit", "via": "vault-policy:encrypt"}]),
        store("vault-prod", "vault", "jwt", "transit/keys/jwt", algorithm="RSA", key_size=2048,
              key_type="private-key", purposes=["sign"], created=days(700),
              used_by=[{"type": "policy", "id": "auth-signer", "via": "vault-policy:sign"}]),
    ]  # fmt: skip
    hsm = [
        store("luna-dc1", "pkcs11", "PIN-ZPK", "luna:zpk-01", algorithm="3DES", key_size=192, key_type="secret-key",
              purposes=["encrypt"], created=days(3200), hardware_backed=True),
        store("luna-dc1", "pkcs11", "card-data-kek", "luna:kek-07", algorithm="AES", key_size=256,
              key_type="secret-key", purposes=["wrap"], created=days(90), hardware_backed=True, fips_validated=True),
    ]  # fmt: skip
    tls = [
        store("edge", "tls", "portal.demobank.example:443", "portal.demobank.example:443", kind=KIND_PROTOCOL,
              protocol="TLS", protocol_version="TLSv1.2", cipher_suites=["ECDHE-RSA-AES128-GCM-SHA256"],
              weak_versions_accepted=["TLSv1"], key_exchange="x25519"),
    ]  # fmt: skip
    return [SourceResult(name="aws-prod", type="aws-kms", assets=aws),
            SourceResult(name="vault-prod", type="vault", assets=vault),
            SourceResult(name="luna-dc1", type="pkcs11", assets=hsm),
            SourceResult(name="edge", type="tls", assets=tls)]  # fmt: skip


def estate() -> Inventory:
    tmp = Path(tempfile.mkdtemp())
    (tmp / "certs").mkdir()
    files_estate(tmp / "certs")
    code = str(ROOT / "tests" / "fixtures" / "code-sample")
    results = [build(SourceConfig(name="web-certs", type="pem", options={"paths": [str(tmp / "certs")]})).run(),
               build(SourceConfig(name="payments-repo", type="code", options={"paths": [code]})).run()]  # fmt: skip
    inv = Inventory(generated_at=NOW, sources=results + key_stores())
    policy = Policy.default()
    inv.policy_name, inv.policy_pack = policy.name, policy.describe()
    inv.findings = evaluate(inv.assets, policy, today=NOW.date())
    link_apply(inv, [{"name": "payments-api", "owner": "payments team", "uses": [{"principal": "payments"}]},
                     {"name": "auth-service", "uses": [{"name": "jwt"}]}], policy)  # fmt: skip
    (tmp / "logs").mkdir()
    for f in ("cloudtrail.json", "vault-audit.log"):
        shutil.copy(LOGS / f, tmp / "logs" / f)
    here = Path.cwd()
    os.chdir(tmp)  # relative log paths, so the report shows logs/... and not this machine's folders
    try:
        usage_apply(inv, [{"type": "cloudtrail", "path": "logs/cloudtrail.json", "sources": ["aws-prod"]},
                          {"type": "vault-audit", "path": "logs/vault-audit.log", "sources": ["vault-prod"]}],
                    policy)  # fmt: skip
    finally:
        os.chdir(here)
    shutil.rmtree(tmp, ignore_errors=True)
    return inv


def main() -> None:
    from playwright.sync_api import sync_playwright

    inv = estate()
    html = OUT / "_report.html"
    html.write_text(html_report.render(inv))
    frames = Path(tempfile.mkdtemp())
    with sync_playwright() as p:
        b = p.chromium.launch(args=["--use-gl=swiftshader", "--enable-webgl", "--ignore-gpu-blocklist"])
        page = b.new_page(viewport={"width": 1100, "height": 1200}, device_scale_factor=2)
        page.goto(html.as_uri())
        page.screenshot(path=str(OUT / "report.png"), clip={"x": 0, "y": 0, "width": 1100, "height": 1200})
        for heading, name, height in (("Findings", "findings.png", 900), ("Observed use", "observed-use.png", 820)):
            box = page.locator(f"h2:text-matches('^{heading} ')").bounding_box()
            page.screenshot(path=str(OUT / name), full_page=True,
                            clip={"x": 0, "y": box["y"] - 16, "width": 1100, "height": height})  # fmt: skip
        page = b.new_page(viewport={"width": 960, "height": 640}, device_scale_factor=1)
        page.goto((ROOT / "docs" / "3d" / "index.html").as_uri() + "#capture")
        page.wait_for_function("window.__kc && window.__kc.ready", timeout=30000)
        page.evaluate("document.fonts.ready")
        n = 90
        for i in range(n):
            page.evaluate(f"window.__kc.capture({i}, {n})")
            page.screenshot(path=str(frames / f"f{i:03d}.png"))
        b.close()
    html.unlink()
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "15", "-i", str(frames / "f%03d.png"), "-vf",
                    "split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];"
                    "[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle",
                    "-loop", "0", str(OUT / "keycensus-3d.gif")], check=True)  # fmt: skip
    shutil.rmtree(frames, ignore_errors=True)
    print(f"{len(inv.assets)} assets, {len(inv.findings)} findings; wrote the README images to docs/img/")


if __name__ == "__main__":
    main()
