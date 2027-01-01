# ruff: noqa: E501 - the page is one long HTML text
"""Build docs/Try-KeyCensus.pdf, the step-by-step guide for a program manager.

Run it from anywhere: python docs/guide/try_keycensus.py
It needs Playwright with Chromium, and Pillow. Each command has a Mac and a Windows form.
"""

import base64
import html
import io
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent
U = "https://raw.githubusercontent.com/FlavioImbertDomingos/keycensus/v0.49.0/docs/examples"
MAC = {}
WIN = {}
MAC[1] = (
    "mkdir -p ~/keycensus-test\ncd ~/keycensus-test\npython3 -m venv .venv\n.venv/bin/pip install keycensus\n.venv/bin/keycensus --version"
)
WIN[1] = (
    "mkdir ~\\keycensus-test\ncd ~\\keycensus-test\npy -m venv .venv\n.venv\\Scripts\\pip install keycensus\n.venv\\Scripts\\keycensus --version"
)
MAC[2] = (
    f"E={U}\ncurl -fsS -o server1.json $E/server1/inventory.json\ncurl -fsS -o server2.json $E/server2/inventory.json\ncurl -fsS -o vendors.yml $E/vendors.yml"
)
WIN[2] = (
    f'$E="{U}"\ncurl.exe -fsS -o server1.json "$E/server1/inventory.json"\ncurl.exe -fsS -o server2.json "$E/server2/inventory.json"\ncurl.exe -fsS -o vendors.yml "$E/vendors.yml"'
)
MAC[3] = (
    ".venv/bin/keycensus merge one=server1.json two=server2.json -o example\n.venv/bin/keycensus board -i example/inventory.json --vendors vendors.yml -o example-board\nopen example-board/board.html"
)
WIN[3] = (
    ".venv\\Scripts\\keycensus merge one=server1.json two=server2.json -o example\n.venv\\Scripts\\keycensus board -i example\\inventory.json --vendors vendors.yml -o example-board\nstart example-board\\board.html"
)
MAC[4] = "open example/report.html"
WIN[4] = "start example\\report.html"
MAC[5] = (
    "echo 'sources: [{name: website, type: tls, endpoints: [\"github.com:443\"]}]' > site.yml\n.venv/bin/keycensus scan -c site.yml -o site\nopen site/report.html"
)
WIN[5] = (
    "'sources: [{name: website, type: tls, endpoints: [\"github.com:443\"]}]' | Set-Content site.yml\n.venv\\Scripts\\keycensus scan -c site.yml -o site\nstart site\\report.html"
)
MAC[6] = "open -e vendors.yml"
WIN[6] = "notepad vendors.yml"
MAC[7] = ".venv/bin/keycensus board -i site/inventory.json --vendors vendors.yml -o my-board\nopen my-board/board.html"
WIN[7] = (
    ".venv\\Scripts\\keycensus board -i site\\inventory.json --vendors vendors.yml -o my-board\nstart my-board\\board.html"
)
VENDOR = """vendors:
  - name: Vendor A
    owner: One person's name
    devices: 120
    asked: 2027-01-05
    notice: 2027-06-30
    replace_months: 9
  - name: Vendor B
    owner: One person's name
    devices: 30"""


def code(n):
    e = html.escape
    return f'<div class="os"><b>Mac</b><pre>{e(MAC[n])}</pre><b>Windows</b><pre>{e(WIN[n])}</pre></div>'


def font():
    data = (HERE / "fonts" / "inter-latin-wght-normal.woff2").read_bytes()
    return "data:font/woff2;base64," + base64.b64encode(data).decode()


def board_top():
    """The top of the example board page, as far as the first vendor."""
    im = Image.open(DOCS / "img" / "board.png")
    out = io.BytesIO()
    im.crop((0, 0, im.width, 1520)).save(out, "PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


D = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Try KeyCensus, step by step</title><style>
@font-face{{font-family:Inter;src:url({font()}) format("woff2");font-weight:100 900}}
@page{{size:Letter;margin:17mm 18mm 18mm;@bottom-right{{content:counter(page) " / " counter(pages);font:9pt Inter;color:#566273}}@bottom-left{{content:"Try KeyCensus, step by step";font:9pt Inter;color:#566273}}}}
*{{box-sizing:border-box}}body{{font:11pt/1.5 Inter;color:#16202b;margin:0}}
h1{{font-size:27pt;line-height:1.1;letter-spacing:-.03em;margin:0 0 6pt}}h2{{font-size:15pt;letter-spacing:-.01em;margin:22pt 0 6pt;break-after:avoid}}h3{{font-size:11.5pt;margin:12pt 0 3pt;break-after:avoid}}
p{{margin:0 0 7pt}}ul,ol{{margin:0 0 8pt;padding-left:17pt}}li{{margin-bottom:3pt}}.lead{{font-size:13pt;color:#3c4a59}}
pre{{font:8.3pt/1.5 "JetBrains Mono",monospace;background:#eef2f5;border-radius:5pt;padding:7pt 9pt;margin:2pt 0 7pt;white-space:pre-wrap;overflow-wrap:anywhere;font-variant-ligatures:none}}code{{font:9pt "JetBrains Mono",monospace}}
.os{{break-inside:avoid;margin:6pt 0}}.os b{{font-size:9.5pt;color:#0b6b54}}table{{width:100%;border-collapse:collapse;margin:6pt 0 10pt;break-inside:avoid}}th,td{{text-align:left;vertical-align:top;padding:5pt 8pt 5pt 0;border-bottom:.6pt solid #cfd6de}}th{{font-size:9.5pt;color:#566273}}
img{{width:100%;border:.6pt solid #cfd6de;border-radius:4pt;margin:6pt 0}}.note{{background:#eaf5f1;border-radius:5pt;padding:8pt 11pt;margin:8pt 0;break-inside:avoid}}.pb{{break-before:page}}
</style></head><body>
<h1>Try KeyCensus, step by step</h1>
<p class="lead">For a program manager. About 30 minutes, on your own computer, starting with made-up data.</p>
<p>KeyCensus is a free, open-source tool that lists the cryptography an organization uses: keys, certificates, connections and the software behind them. It says what is out of date, who has to fix it and by when. It also makes one page for a board.</p>
<table><tr><th>Part</th><th>What you do</th><th>Time</th></tr>
<tr><td>1. Install</td><td>Put KeyCensus in one folder on your computer</td><td>10&nbsp;min</td></tr>
<tr><td>2. See the example</td><td>Make the board page and the report from made-up servers and vendors</td><td>5&nbsp;min</td></tr>
<tr><td>3. Check one website</td><td>Run a real scan of one public website</td><td>5&nbsp;min</td></tr>
<tr><td>4. Use your own vendors</td><td>List two or three vendors and make your own page</td><td>10&nbsp;min</td></tr></table>
<p>You can stop after any part. If you only have five minutes, look at the picture of the example page in part 2 and skip the installation.</p>
<h3>What is safe to know first</h3>
<ul><li>KeyCensus only reads. It doesn't change, renew or delete anything on the systems it scans.</li>
<li>The results are files in your folder. Parts 1 to 3 use the internet only to download KeyCensus and the example, and to connect to the website you name.</li>
<li>It writes down names, places and dates of keys. It doesn't copy the secret keys.</li>
<li>The results describe an organization's weak points, so treat real ones as confidential.</li></ul>
<div class="note"><b>Ask before you use a work computer or scan a work system.</b> Your IT team may not allow new software, and a scan needs the permission of whoever owns the system. The made-up example needs no permission, except to install the tool.</div>

<h2>Part 1. Install</h2>
<p>You need Python 3.11 or newer. It's free, from <code>python.org/downloads</code>. On Windows, leave the installer's options as they are.</p>
<ol><li>Open the command window. On a Mac it's <b>Terminal</b>. On Windows it's <b>PowerShell</b>. Both are in your applications.</li>
<li>Copy the lines for your computer, paste them and press Enter.</li></ol>
{code(1)}
<p>The last line should print <code>keycensus, version 0.49.0</code> or a higher number. Keep this window open for the next parts. If you close it, open it again and type <code>cd ~/keycensus-test</code>.</p>

<h2>Part 2. See the example</h2>
<p>These lines download two made-up servers and four made-up vendors:</p>
{code(2)}
<p>Now make the page for the board. It opens in your browser:</p>
{code(3)}
<h3>How to read the page</h3>
<ul><li><b>We don't know yet</b> is the number to look at first. In the example it's 353 devices, because three vendors haven't answered. While it's large, the other numbers are minimums.</li>
<li><b>To decide</b> is the list for the meeting.</li>
<li><b>Waiting on vendors</b> shows one person's name and one deadline per vendor. The deadline is the earlier of two dates: the last day to give notice on the contract, and the day a replacement would have to start.</li></ul>
<img src="{board_top()}" alt="The top of the example board page: 353 devices not known yet, two decisions and the first vendor" style="width:88%;display:block;margin:6pt auto">
<p>The same data also makes a report for the technical team. Open it and look at "What to fix, step by step". Each line says what to change and where:</p>
{code(4)}

<h2>Part 3. Check one website</h2>
<p>This is a real scan, of one public website. It makes a few connections, as a browser does, and looks at how they are protected. The example uses <code>github.com</code>. To check another one, change that name in the first line. Use a website you own or have permission to check.</p>
{code(5)}
<p>The report opens with a few lines in plain words: what to fix now, what to plan, and what is already done. If it says the connection is protected against future quantum computers, that website has made the first part of the change.</p>

<h2>Part 4. Use your own vendors</h2>
<p>This is the part made for your side of the work. Do part 3 first. The vendor list is a short text file you write. KeyCensus reads it and sends nothing to a vendor. Open the example:</p>
{code(6)}
<p>Type over the names, numbers and dates with your own, and delete the vendors and lines you don't need. Keep the spaces at the start of each line. Use code names if the real ones are sensitive. A short list looks like this. Type it, because a copy can lose the spaces:</p>
<pre style="break-inside:avoid">{html.escape(VENDOR)}</pre>
<table><tr><th>Line</th><th>What to write</th></tr>
<tr><td><code>owner</code></td><td>The one person who chases the answer</td></tr>
<tr><td><code>devices</code></td><td>How many you have. They count as unknown until the vendor answers</td></tr>
<tr><td><code>asked</code></td><td>The day you sent the question. Leave the line out if you haven't</td></tr>
<tr><td><code>notice</code></td><td>The last day to give notice on the contract</td></tr>
<tr><td><code>replace_months</code></td><td>How long a replacement would take. It counts as 12 if you leave it out</td></tr></table>
<p>When a vendor answers, add <code>answered:</code> with the date and <code>can_change: yes</code> or <code>no</code>. If they give a date for the change, add <code>committed:</code> with that date.</p>
<p>Save the file and make your page:</p>
{code(7)}
<p>Make it again in the same folder each month. From the second time, the page shows whether "We don't know yet" is going down.</p>

<h2>Using it in a real program</h2>
<p>You don't need to run the scans yourself. This is how the work could be split:</p>
<table><tr><th>Who</th><th>Does what</th><th style="width:26%">Gets</th></tr>
<tr><td>Engineers who run the systems</td><td>Scan their servers, key stores, load balancers and code. For plant networks, read recorded traffic, so nothing touches the devices</td><td>The report, with each fix</td></tr>
<tr><td>Program manager</td><td>Keeps the vendor list, with one name and two dates for each</td><td>The board page, every month</td></tr>
<tr><td>Board or steering group</td><td>Takes the decisions on the page</td><td>One page</td></tr></table>
<p>To start, ask an engineer for a scan of one system and its file called <code>inventory.json</code>. Put that file in your folder and use its name after <code>-i</code> in the last command of part 4.</p>
<h3>What it can't tell you</h3>
<ul><li>It only knows what was scanned and what you listed. A system in neither is missing, and the page won't say so.</li>
<li>A scan of the network can't see what signs a device's firmware. That answer comes from the vendor.</li>
<li>It has an owner and dates for each vendor, but no costs yet.</li></ul>

<h2>If something goes wrong</h2>
<table><tr><th>You see</th><th>Do this</th></tr>
<tr><td><code>command not found</code> or "not recognized"</td><td>Python isn't installed, or you are in another folder. Type <code>cd ~/keycensus-test</code> and try again</td></tr>
<tr><td>"No matching distribution found"</td><td>Your Python is older than 3.11. Install a newer one, delete the folder and repeat part 1</td></tr>
<tr><td>An error that names a vendor and a line</td><td>Fix that line in the vendor list. Dates look like <code>2027-06-30</code></td></tr>
<tr><td>Anything else</td><td>Send me a picture of the window on LinkedIn</td></tr></table>
<p>To remove everything, delete the <code>keycensus-test</code> folder. Nothing else was installed, apart from Python.</p>
<h3>Three questions I'd like your answer to</h3>
<ol><li>What is the first question your board would ask about the page?</li><li>Where did you stop, or have to read twice?</li><li>What is missing for you to use it in a program?</li></ol>
<p>The code, the full documentation and the videos are at <code>github.com/FlavioImbertDomingos/keycensus</code>.</p>
<p>Flavio Domingos, January 2027</p>
</body></html>"""
for commands in (*MAC.values(), *WIN.values()):
    for line in commands.split("\n"):
        # A longer line wraps in the PDF, and a copy of it then breaks in two.
        assert len(line) <= 97, line

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page()
    page.set_content(D)
    page.evaluate("document.fonts.ready")
    page.pdf(path=str(DOCS / "Try-KeyCensus.pdf"), prefer_css_page_size=True, print_background=True)
    browser.close()
