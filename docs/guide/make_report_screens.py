"""The report screenshots in the README, the guide and docs/EXAMPLES.md, drawn with the current report.

    python docs/guide/make_report_screens.py DEMO_INVENTORY     # an inventory.json of the Docker demo

Needs Playwright with Chromium. The findings are worked out again from the demo's assets, so an inventory from an
older version still gives the current report. The to-do list comes from the inventories in docs/examples.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from click.testing import CliRunner
from playwright.sync_api import sync_playwright

from keycensus.cli import main

DOCS = Path(__file__).resolve().parents[1]
# what to draw: (report, heading to start at, width, height, scale, file)
SHOTS = [
    ("demo", None, 1100, 1200, 2, "img/report.png"),
    ("demo", "Findings", 1100, 900, 2, "img/findings.png"),
    ("demo", None, 1100, 1000, 1.5, "guide/img/report-top.png"),
    ("demo", "Findings", 1100, 900, 1.5, "guide/img/report-findings.png"),
    ("examples", "What to fix, step by step", 1180, 0, 2, "img/what-to-fix.png"),
    ("examples", "What to fix, step by step", 1180, 0, 1.5, "guide/img/what-to-fix.png"),
    ("board", None, 1000, -1, 2, "img/board.png"),  # -1: the whole page
]


def report(parts: list[str], out: Path) -> Path:
    r = CliRunner().invoke(main, ["merge", *parts, "-o", str(out), "-f", "html", "-f", "json"])
    if r.exit_code:
        raise SystemExit(r.output)
    return out / "report.html"


def board(inventory: Path, out: Path) -> Path:
    r = CliRunner().invoke(main, ["board", "-i", str(inventory), "--vendors", str(DOCS / "examples/vendors.yml"),
                                  "-o", str(out), "--as-of", "2027-01-04"])  # fmt: skip
    if r.exit_code:
        raise SystemExit(r.output)
    return out / "board.html"


def run(demo: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        pages = {
            "demo": report([f"demo={demo}"], Path(tmp) / "demo"),
            "examples": report([str(DOCS / "examples" / s) for s in ("server1", "server2")], Path(tmp) / "examples"),
        }
        pages["board"] = board(Path(tmp) / "examples" / "inventory.json", Path(tmp) / "board")
        browser = p.chromium.launch()
        for name, heading, width, height, scale, target in SHOTS:
            page = browser.new_page(viewport={"width": width, "height": 1000}, device_scale_factor=scale)
            page.goto(pages[name].as_uri())
            page.evaluate("document.querySelectorAll('#fixes details').forEach(d => { d.open = true })")
            top = 0
            if heading:
                top = page.evaluate(
                    "h => [...document.querySelectorAll('h2')].find(x => x.textContent.trim().startsWith(h))"
                    ".getBoundingClientRect().top - 16", heading)  # fmt: skip
            if not height:  # the whole section
                height = page.evaluate("document.querySelector('#fixes').getBoundingClientRect().bottom") - top + 16
            if height < 0:
                height = page.evaluate("document.documentElement.scrollHeight")
            page.screenshot(path=str(DOCS / target), full_page=True,
                            clip={"x": 0, "y": top, "width": width, "height": height})  # fmt: skip
            print(target)
        browser.close()


if __name__ == "__main__":
    if len(sys.argv) != 2 or not json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")).get("assets"):
        raise SystemExit(__doc__)
    run(Path(sys.argv[1]).resolve())
