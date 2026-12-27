#!/usr/bin/env python3
"""Screenshots of the web UI for the training guide (module 17) and training episode 27.

Starts the UI on a sample estate, signs people in through the test OpenID provider the UI tests use, does the
steps the guide describes in a real browser (Playwright, Chromium), and saves a screenshot after each one to
docs/guide/img/ui-*.png. The pictures are of the real pages: run it again after a UI change.

    python docs/guide/make_ui_screens.py
"""

from __future__ import annotations

import sys
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright  # noqa: E402

from keycensus.analysis.policy import Policy, evaluate  # noqa: E402
from keycensus.model import (  # noqa: E402
    KIND_CERTIFICATE,
    KIND_KEY,
    KIND_PROTOCOL,
    Application,
    CryptoAsset,
    Inventory,
    SourceResult,
    utcnow,
)
from tests.test_web_ui import Lab  # noqa: E402

OUT = ROOT / "docs" / "guide" / "img"
WIDTH = 1280


def estate() -> Inventory:
    now = utcnow()
    zone_pci, zone_corp = {"agent": "pci-east", "zone": "pci"}, {"agent": "corp-1", "zone": "corporate"}

    def key(src, name, alg, size, apps=(), days=400, extra=None, curve=None, **kw):
        return CryptoAsset(source=src, source_type="pkcs11" if src == "pci-hsm" else "aws-kms", kind=KIND_KEY,
                           name=name, native_id=name, algorithm=alg, key_size=size, curve=curve,
                           key_type="private-key" if alg != "AES" else "secret-key", location=f"{src}/{name}",
                           applications=list(apps), created=now - timedelta(days=days),
                           extra={**zone_pci, **(extra or {})}, **kw)  # fmt: skip

    def cert(name, alg, size, expires_days, apps=(), zone=zone_corp, curve=None):
        return CryptoAsset(source="corp-tls", source_type="tls", kind=KIND_CERTIFICATE, name=name, native_id=name,
                           algorithm=alg, key_size=size, curve=curve, location=f"{name}:443",
                           applications=list(apps), created=now - timedelta(days=300),
                           expires=now + timedelta(days=expires_days),
                           extra={**zone, "subject": f"CN={name}", "issuer": "CN=Example Issuing CA 2"})  # fmt: skip

    assets = [
        key("pci-hsm", "pay-signing", "RSA", 1024, ["payments"], days=1900),
        key("pci-hsm", "pay-pin-zmk", "AES", 128, ["payments"], days=1200),
        key("pci-hsm", "token-vault-kek", "AES", 256, ["tokenization"], days=200),
        key("pci-hsm", "legacy-batch", "RSA", 2048, days=2600),
        key("pci-hsm", "ec-settlement", "EC", 256, ["payments"], days=500, curve="P-256"),
        key("aws-kms", "billing-data-key", "AES", 256, ["billing"], days=800, rotation_enabled=False),
        key("aws-kms", "old-export-key", "RSA", 2048, days=1500),
        cert("api.payments.example.com", "RSA", 2048, 12, ["payments"], zone=zone_pci),
        cert("portal.example.com", "EC", 256, 210, ["billing"], curve="P-256"),
        cert("intranet.example.com", "RSA", 2048, 40),
        CryptoAsset(
            source="corp-tls",
            source_type="tls",
            kind=KIND_PROTOCOL,
            name="vpn.example.com:443",
            native_id="vpn",
            algorithm="TLS",
            location="vpn.example.com:443",
            protocol_version="TLSv1.2",
            cipher_suites=["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"],
            extra={**zone_corp},
        ),  # fmt: skip
    ]
    srcs: dict[str, SourceResult] = {}
    for a in assets:
        srcs.setdefault(a.source, SourceResult(name=a.source, type=a.source_type)).assets.append(a)
    inv = Inventory(generated_at=now, sources=list(srcs.values()), applications=[
        Application(name="payments", owner="erin@example.com"),
        Application(name="tokenization", owner="group:app-owners"),
        Application(name="billing", owner="gina@example.com"),
    ])  # fmt: skip
    inv.findings = evaluate(inv.assets, Policy.default())
    return inv


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    mp = pytest.MonkeyPatch()
    lab = Lab(Path(tempfile.mkdtemp(prefix="kc-ui-screens-")), mp, inventory=estate())
    from keycensus.records import apply  # noqa: PLC0415

    apply(lab.inv, lab.records)  # what the server does at every rebuild: due dates from the policy
    lab.state.current = lab.inv.to_dict()
    exe = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/chromium") if Path(p).exists()), None)
    shots = []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=exe) if exe else pw.chromium.launch()
            pages: dict = {}

            def person(name: str):
                if name not in pages:
                    page = browser.new_context(viewport={"width": WIDTH, "height": 800},
                                               device_scale_factor=2).new_page()  # fmt: skip
                    lab.idp.login_as = name
                    page.goto(f"{lab.base}/login?next=/ui/")
                    page.wait_for_url(f"{lab.base}/ui/")
                    pages[name] = page
                return pages[name]

            def shot(page, name: str, selector: str | None = None):
                path = OUT / f"ui-{name}.png"
                page.locator(selector or "body").first.screenshot(path=str(path))  # the content, not the window
                shots.append(path.name)

            alice = person("alice")
            shot(alice, "overview")
            alice.goto(f"{lab.base}/ui/findings")
            shot(alice, "findings")
            alice.goto(f"{lab.base}/ui/unclaimed")
            shot(alice, "unclaimed")

            # alice (crypto team) claims a key nobody owns, and assigns another to a group
            alice.click("text=legacy-batch")
            alice.locator("button", has_text="Claim this asset").click()
            alice.goto(f"{lab.base}/ui/unclaimed")
            alice.click("text=old-export-key")
            alice.locator("input[name=owner]").fill("group:data-platform")
            alice.locator("input[name=note]").fill("exports moved to the data platform team in 2026")
            shot(alice, "assign", "form.box >> nth=1")
            alice.locator("button", has_text="Assign owner").click()

            # erin owns pay-signing through the payments application: due date, then an exception
            erin = person("erin")
            erin.goto(f"{lab.base}/ui/findings?q=pay-signing")
            erin.click("text=pay-signing")
            row = erin.locator("tr", has=erin.locator("td.sev-high, td.sev-critical")).first
            row.locator("textarea[name=reason]").fill(
                "The HSM firmware that supports 2048-bit RSA signing ships in the Q3 maintenance window"
            )
            row.locator("textarea[name=controls]").fill(
                "Key used only inside the PCI segment; signing calls logged and reviewed weekly"
            )
            row.locator("input[name=expires]").fill((utcnow() + timedelta(days=150)).date().isoformat())
            shot(erin, "request", "tr:has(td.sev-high) >> nth=0")
            row.locator("text=Request exception").click()
            shot(erin, "asset")

            carol = person("carol")
            carol.goto(f"{lab.base}/ui/exceptions")
            shot(carol, "exceptions-waiting")
            carol.locator("button", has_text="Approve").first.click()
            shot(carol, "exceptions-one-of-two")
            dave = person("dave")
            dave.goto(f"{lab.base}/ui/exceptions")
            dave.locator("button", has_text="Approve").first.click()
            shot(dave, "exceptions-approved")

            # carol signs off the annual review
            carol.goto(f"{lab.base}/ui/review")
            carol.locator("input[name=scope]").fill("All sources in both zones: PCI HSM, AWS KMS, corporate TLS")
            carol.locator("textarea[name=summary]").fill(
                "RSA-1024 on pay-signing accepted until the Q3 firmware (EX-0001). TLS 1.2 CBC suites on the VPN "
                "to be removed in Q2. Post-quantum plan: hybrid TLS on the payments API first."
            )
            shot(carol, "review")
            carol.locator("button", has_text="Sign off").click()
            alice.goto(f"{lab.base}/ui/")
            shot(alice, "overview-after")
            alice.goto(f"{lab.base}/ui/findings?status=accepted")
            shot(alice, "findings-accepted")
            browser.close()
    finally:
        lab.close()
        mp.undo()
    print("wrote " + ", ".join(shots))


if __name__ == "__main__":
    main()
