"""Build docs/KeyCensus-training-guide.pdf from docs/guide/guide.md.

    make training-guide          (or: python docs/guide/build.py)

The guide is Markdown with a few conventions: ```console blocks are commands and file contents, ```output blocks
are what KeyCensus printed, a paragraph that starts with "What you will learn:" is the module's summary box, and
one that starts with "Answers." holds the answers to "Check yourself". Chromium (through Playwright) prints it;
the contents page gets its page numbers from a first print, found with pypdf. Needs `make training-deps`.
"""

from __future__ import annotations

import html
import io
import re
import sys
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright
from pypdf import PdfReader

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "guide.md"
OUT = HERE.parent / "KeyCensus-training-guide.pdf"
TITLE = "KeyCensus, step by step"
FOOTER = (
    '<div style="width:100%;font-family:Inter,Arial,sans-serif;font-size:7.5pt;color:#353b42;'
    'padding:0 0.75in;display:flex;justify-content:space-between">'
    f'<span>{TITLE}</span><span class="pageNumber"></span></div>'
)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def to_html(md: str, pages: dict[str, int] | None) -> tuple[str, list[str]]:
    body = markdown.markdown(md, extensions=["tables", "fenced_code", "attr_list", "md_in_html"])
    body = re.sub(
        r"<p><strong>What you will learn:</strong>", '<p class="learn"><strong>What you will learn:</strong>', body
    )
    body = re.sub(r"<p><strong>Answers\.</strong>", '<p class="answers"><strong>Answers.</strong>', body)
    body = re.sub(r'<p><img alt="([^"]*)" src="([^"]+)" /></p>',
                  r'<figure><img alt="\1" src="\2"><figcaption>\1</figcaption></figure>', body)  # fmt: skip

    entries = []

    def heading(m: re.Match) -> str:
        attrs, text = m.group(1), m.group(2)
        plain = re.sub(r"<[^>]+>", "", text)
        if "contents" in attrs:
            return f"<h2{attrs}>{text}</h2>"
        sid = slug(plain)
        entries.append((sid, html.unescape(plain)))
        return f'<h2 id="{sid}">{text}</h2>'

    body = re.sub(r"<h2([^>]*)>(.*?)</h2>", heading, body)
    toc = "\n".join(
        f'<li><a href="#{sid}">{html.escape(text)}</a><span>{(pages or {}).get(text, "")}</span></li>'
        for sid, text in entries
    )
    body = body.replace("<!-- toc -->", f'<ol class="toc">{toc}</ol>')
    doc = (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{TITLE}</title>'
        f'<link rel="stylesheet" href="style.css"></head><body>{body}</body></html>'
    )
    return doc, [t for _, t in entries]


def render(page, doc: str) -> bytes:
    tmp = HERE / ".guide.html"
    tmp.write_text(doc)
    try:
        page.goto(tmp.as_uri())
        page.wait_for_load_state("networkidle")
        page.evaluate("document.fonts.ready")
        return page.pdf(format="Letter", print_background=True, prefer_css_page_size=True, display_header_footer=True,
                        header_template="<div></div>", footer_template=FOOTER)  # fmt: skip
    finally:
        tmp.unlink(missing_ok=True)


def page_numbers(pdf: bytes, titles: list[str]) -> dict[str, int]:
    """The page each heading starts on: the first page whose text begins with it, after the contents page."""
    texts = [re.sub(r"\s+", " ", p.extract_text() or "") for p in PdfReader(io.BytesIO(pdf)).pages]
    found, start = {}, 2
    for t in titles:
        key = re.sub(r"\s+", " ", t)[:40]
        for i in range(start, len(texts)):
            if key in texts[i][:200]:
                found[t], start = i + 1, i + 1
                break
    return found


def main() -> int:
    md = SOURCE.read_text()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        doc, titles = to_html(md, None)
        first = render(page, doc)
        pages = page_numbers(first, titles)
        missing = [t for t in titles if t not in pages]
        doc, _ = to_html(md, pages)
        pdf = render(page, doc)
        browser.close()
    OUT.write_bytes(pdf)
    print(f"wrote {OUT.relative_to(HERE.parent.parent)} ({len(PdfReader(io.BytesIO(pdf)).pages)} pages)")
    if missing:
        print("no page found for:", ", ".join(missing), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
