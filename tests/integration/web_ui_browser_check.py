#!/usr/bin/env python3
"""The web UI in a real browser (headless Chromium, Playwright), signed in through a test OpenID provider.

Walks the main flows the way people would: an application owner requests a risk exception for a high
finding, two approvers approve it one after the other, the requester finds no way to approve it, the crypto
team claims an unowned key. Also checks the Content-Security-Policy holds: no script runs, nothing loads
from elsewhere.

    python tests/integration/web_ui_browser_check.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright  # noqa: E402

from tests.test_web_ui import Lab  # noqa: E402


def ok(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        raise SystemExit(1)


def main() -> None:
    mp = pytest.MonkeyPatch()
    lab = Lab(Path(tempfile.mkdtemp(prefix="kc-ui-")), mp)
    exe = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/chromium") if Path(p).exists()), None)
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=exe) if exe else pw.chromium.launch()
            pages = {}
            problems: list[str] = []

            def person(name: str):
                if name not in pages:
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.on("console", lambda m: problems.append(f"{name} console: {m.text}") if m.type == "error"
                            else None)  # fmt: skip
                    page.on("dialog", lambda d: (problems.append(f"{name} saw a dialog: {d.message}"), d.dismiss()))
                    page.on("request", lambda r: problems.append(f"{name} loaded {r.url}")
                            if not r.url.startswith((lab.base, lab.idp.issuer)) else None)  # fmt: skip
                    lab.idp.login_as = name
                    page.goto(f"{lab.base}/login?next=/ui/")
                    page.wait_for_url(f"{lab.base}/ui/")
                    pages[name] = page
                return pages[name]

            # erin owns pay-signing (through the payments application): request an exception for its high finding
            erin = person("erin")
            ok("Overview" in erin.content(), "erin signs in and sees the overview")
            erin.goto(f"{lab.base}/ui/findings?q=pay-signing")
            erin.click("text=pay-signing")
            row = erin.locator("tr", has=erin.locator("td.sev-high, td.sev-critical")).first
            row.locator("textarea[name=reason]").fill("The HSM firmware that supports 2048-bit keys ships in Q3")
            row.locator("textarea[name=controls]").fill("Key used only inside the PCI segment; access logged")
            row.locator("input[name=expires]").fill(_in(150))
            row.locator("text=Request exception").click()
            ok("exception requested" in erin.content(), "erin requests an exception from the asset page")
            ok("waiting for approval" in erin.content(), "the finding shows it waits for approval")
            erin.goto(f"{lab.base}/ui/exceptions")
            ok(erin.locator("button", has_text="Approve").count() == 0, "erin has no Approve button on her own request")

            # carol approves; it still needs a second approver
            carol = person("carol")
            carol.goto(f"{lab.base}/ui/exceptions")
            carol.locator("button", has_text="Approve").first.click()
            ok("EX-0001 approved" in carol.content(), "carol approves")
            ok("1 of 2" in carol.content(), "a high finding still needs a second approver")
            ok(carol.locator("button", has_text="Approve").count() == 0, "carol cannot approve twice")

            dave = person("dave")
            dave.goto(f"{lab.base}/ui/exceptions")
            dave.locator("button", has_text="Approve").first.click()
            ok("Approved (1)" in dave.content(), "dave's approval makes it approved")
            dave.goto(f"{lab.base}/ui/findings?status=accepted")
            ok("pay-signing" in dave.content(), "the finding shows as accepted")

            # alice (crypto team) claims the key nobody owns
            alice = person("alice")
            alice.goto(f"{lab.base}/ui/unclaimed")
            alice.click("text=orphan-key")
            alice.locator("button", has_text="Claim this asset").click()
            ok("claimed" in alice.content() and "alice@example.com" in alice.content(), "alice claims orphan-key")

            # frank only reads
            frank = person("frank")
            frank.goto(f"{lab.base}/ui/asset?id={lab.asset('orphan-key')['id']}")
            ok(frank.locator("form[method=post]").count() == 0, "frank sees no forms")
            frank.goto(f"{lab.base}/ui/findings")
            ok(frank.locator("script").count() == 0, "the planted certificate subject is text, not a script")

            ok(not problems, "no console errors and nothing loaded from elsewhere" + (f": {problems}" if problems
                                                                                      else ""))  # fmt: skip
            browser.close()
        state = lab.records.state()
        ex = state.exceptions["EX-0001"]
        ok([a["by"] for a in ex["approvals"]] == ["carol@example.com", "dave@example.com"]
           and ex["requested_by"] == "erin@example.com", "the records match what the browser did")  # fmt: skip
        print("\nall web UI browser checks passed")
    finally:
        lab.close()
        mp.undo()


def _in(days: int) -> str:
    from datetime import timedelta

    from keycensus.model import utcnow

    return (utcnow() + timedelta(days=days)).date().isoformat()


if __name__ == "__main__":
    main()
