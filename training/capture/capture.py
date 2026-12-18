"""Screens for the KeyCensus training videos, drawn at 1920 px wide.

Each helper writes one PNG. Screens of exactly 1920x1080 are held still in the video; taller ones are
panned top to bottom over the narration (build.py decides by height).
"""

from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drift import doc_section, fingerprint, sha  # noqa: E402

REPO = Path(__file__).resolve().parents[2]

W, H = 1920, 1080
FONT = "Inter"
MONO = "DejaVu Sans Mono"

BASE_CSS = f"""
*{{box-sizing:border-box;margin:0;padding:0}}
body{{width:{W}px;font-family:{FONT},sans-serif;-webkit-font-smoothing:antialiased}}
.stage{{width:{W}px;min-height:{H}px;padding:84px 80px 64px;position:relative}}
.dark{{background:radial-gradient(1400px 900px at 20% 0%,#1c2b4a 0%,#0d1424 60%,#0a0f1c 100%);color:#e6ecf5}}
.light{{background:linear-gradient(180deg,#eef2f8,#e3e9f2);color:#0f172a}}
.tag{{position:absolute;left:80px;top:30px;font:600 20px {FONT};letter-spacing:.02em;opacity:.75}}
.tag b{{color:#4c8dff;font-weight:700}}
.win{{border-radius:16px;overflow:hidden;box-shadow:0 30px 80px rgba(0,0,0,.45),0 0 0 1px rgba(255,255,255,.06)}}
.bar{{height:52px;display:flex;align-items:center;gap:10px;padding:0 20px;background:#1e2533;color:#9aa6ba;
      font:500 19px {FONT}}}
.dot{{width:14px;height:14px;border-radius:50%}}
.bar .t{{margin-left:16px;flex:1;text-align:center;padding-right:90px}}
.term{{background:#0b1020;padding:26px 32px 30px;font:22px/1.5 '{MONO}',monospace;color:#d7deea;white-space:pre}}
.term .p{{color:#5ad18a}} .term .c{{color:#fff;font-weight:700}} .term .dim{{color:#7d8aa3}}
.term .hl{{background:rgba(255,196,0,.16);box-shadow:-32px 0 0 rgba(255,196,0,.16),32px 0 0 rgba(255,196,0,.16);
           display:inline-block;min-width:100%;border-left:4px solid #ffc400;margin-left:-4px;padding-left:0}}
.term .crit{{color:#ff6b6b;font-weight:700}} .term .high{{color:#ff9f43}} .term .med{{color:#ffd166}}
.term .low{{color:#74b9ff}} .term .info{{color:#a4b0be}} .term .ok{{color:#5ad18a}}
.file{{background:#0f1629;padding:22px 0 28px;font:22px/1.55 '{MONO}',monospace;color:#d7deea}}
.file .ln{{display:flex;white-space:pre;padding-right:32px}}
.file .n{{width:72px;text-align:right;padding-right:22px;color:#4a5878;flex:none}}
.file .hl{{background:rgba(255,196,0,.14);box-shadow:inset 4px 0 0 #ffc400}}
.file .k{{color:#7cc4ff}} .file .s{{color:#a6e3a1}} .file .cm{{color:#6c7a96;font-style:italic}}
.file .v{{color:#f5c2e7}}
.browser .bar{{background:#dfe5ee;color:#334155}}
.url{{flex:1;margin:0 18px 0 30px;height:34px;border-radius:17px;background:#fff;display:flex;align-items:center;
      padding:0 18px;font:500 18px {FONT};color:#334155}}
.page{{background:#fff;position:relative}}
.page img{{display:block;width:100%}}
.box{{position:absolute;border:4px solid #ff3b5c;border-radius:10px;box-shadow:0 0 0 9999px rgba(10,15,28,.0)}}
.note{{position:absolute;background:#ff3b5c;color:#fff;font:700 22px {FONT};padding:8px 14px;border-radius:8px;
       white-space:nowrap}}
h1.title{{font:800 92px/1.04 {FONT};letter-spacing:-.02em;max-width:1500px}}
.kicker{{font:700 26px {FONT};color:#4c8dff;letter-spacing:.14em;text-transform:uppercase;margin-bottom:28px}}
.sub{{font:400 34px/1.45 {FONT};color:#b8c4d8;margin-top:34px;max-width:1450px}}
.list{{margin-top:48px;display:grid;grid-template-columns:repeat(2,1fr);gap:18px 60px;max-width:1600px}}
.list div{{font:500 30px/1.35 {FONT};color:#dbe4f2;padding-left:34px;position:relative}}
.list div:before{{content:"";position:absolute;left:0;top:14px;width:14px;height:14px;border-radius:4px;
                 background:#4c8dff}}
.list div.on{{color:#fff;font-weight:700}} .list div.on:before{{background:#ffc400}}
.list div.off{{color:#66738c}} .list div.off:before{{background:#33405a}}
.points{{margin-top:44px;display:flex;flex-direction:column;gap:22px;max-width:1560px}}
.points div{{font:500 34px/1.4 {FONT};color:#dbe4f2;padding:22px 30px;background:rgba(255,255,255,.05);
            border-left:6px solid #4c8dff;border-radius:10px}}
.points div b{{color:#fff}}
code{{font-family:'{MONO}',monospace;font-size:.9em;color:#ffd78a}}
.flow{{display:flex;gap:22px;align-items:stretch;margin-top:60px}}
.flow .st{{flex:1;background:rgba(255,255,255,.05);border-radius:16px;padding:30px;border-top:6px solid var(--c)}}
.flow .st h3{{font:800 40px {FONT};margin-bottom:18px}} .flow .st p{{font:400 30px/1.45 {FONT};color:#b8c4d8}}
.flow .ar{{align-self:center;font:800 46px {FONT};color:#4c8dff}}
"""


class Screens:
    def __init__(self, out: Path, episode: str, label: str):
        self.out = out
        if self.out.exists():
            for old in self.out.glob("*.png"):
                old.unlink()
        self.out.mkdir(parents=True, exist_ok=True)
        self.meta: dict[str, dict] = {}
        self.label = label
        self.episode = episode
        self.n = 0
        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch(
            args=["--use-gl=swiftshader", "--enable-webgl", "--ignore-gpu-blocklist"]
        )
        self.page = self.browser.new_page(viewport={"width": W, "height": H})
        self._report_pages: dict[str, object] = {}

    def close(self):
        self.browser.close()
        self.pw.stop()

    # ------------------------------------------------------------------ plumbing
    def _name(self, name: str | None) -> Path:
        self.n += 1
        return self.out / f"{self.n:02d}-{name or 'screen'}.png"

    def _shoot(
        self,
        body: str,
        name: str | None,
        cls: str = "dark",
        tag: bool = True,
        full: bool = False,
        deps: list[dict] | None = None,
        content: str | None = None,
    ) -> str:
        label = f'<div class="tag">KeyCensus training · <b>{html.escape(self.label)}</b></div>' if tag else ""
        doc = (
            f"<!doctype html><html><head><meta charset=utf-8><style>{BASE_CSS}</style></head>"
            f'<body><div class="stage {cls}" id="s">{label}{body}</div></body></html>'
        )
        self.page.set_content(doc)
        self.page.evaluate("document.fonts.ready")
        self.page.wait_for_timeout(60)
        h = self.page.evaluate("document.getElementById('s').scrollHeight")
        if not full:
            h = H if h <= H + 4 else h
        path = self._name(name)
        self.page.set_viewport_size({"width": W, "height": max(H, h)})
        self.page.screenshot(path=str(path), clip={"x": 0, "y": 0, "width": W, "height": max(H, h)})
        self.page.set_viewport_size({"width": W, "height": H})
        for d in deps or []:
            d["sha"] = fingerprint(d)
        # content: what the screen shows, with digits masked, so a changed date or count is not a new screen
        self.meta[path.name] = {"deps": deps or [], "content": sha(re.sub(r"\d+", "#", content or body))}
        return path.name

    # ------------------------------------------------------------------ screen kinds
    def title(self, kicker: str, title: str, sub: str = "", name: str = "title") -> str:
        body = (
            f'<div style="display:flex;flex-direction:column;justify-content:center;min-height:900px">'
            f'<div class="kicker">{kicker}</div><h1 class="title">{title}</h1>'
            + (f'<div class="sub">{sub}</div>' if sub else "")
            + "</div>"
        )
        return self._shoot(body, name, tag=False)

    def points(self, heading: str, items: list[str], name: str = "points", kicker: str = "") -> str:
        body = (
            (f'<div class="kicker">{kicker}</div>' if kicker else "")
            + f'<h1 class="title" style="font-size:64px">{heading}</h1><div class="points">'
            + "".join(f"<div>{i}</div>" for i in items)
            + "</div>"
        )
        return self._shoot(body, name)

    def grid(
        self, heading: str, items: list[str], on: list[int] | None = None, name: str = "grid", kicker: str = ""
    ) -> str:
        cls = lambda i: "" if on is None else ("on" if i in on else "off")
        body = (
            (f'<div class="kicker">{kicker}</div>' if kicker else "")
            + f'<h1 class="title" style="font-size:64px">{heading}</h1><div class="list">'
            + "".join(f'<div class="{cls(i)}">{t}</div>' for i, t in enumerate(items))
            + "</div>"
        )
        return self._shoot(body, name)

    def flow(self, heading: str, steps: list[tuple[str, str, str]], name: str = "flow") -> str:
        parts = []
        for i, (t, p, c) in enumerate(steps):
            if i:
                parts.append('<div class="ar">&rarr;</div>')
            parts.append(f'<div class="st" style="--c:{c}"><h3>{t}</h3><p>{p}</p></div>')
        body = f'<h1 class="title" style="font-size:64px">{heading}</h1><div class="flow">{"".join(parts)}</div>'
        return self._shoot(body, name)

    def image(self, path: Path, name: str = "image", caption: str = "") -> str:
        import base64

        data = base64.b64encode(Path(path).read_bytes()).decode()
        cap = f'<div class="sub" style="margin:0 0 26px;font-size:30px">{caption}</div>' if caption else ""
        body = (
            f'{cap}<div style="display:flex;justify-content:center"><img src="data:image/png;base64,{data}" '
            f'style="max-width:1760px;max-height:{860 if caption else 920}px;border-radius:14px;'
            f'box-shadow:0 30px 80px rgba(0,0,0,.45)"></div>'
        )
        return self._shoot(
            body,
            name,
            deps=[{"kind": "file", "file": str(Path(path).resolve().relative_to(REPO))}],
            content=caption + sha(Path(path).read_bytes()),
        )

    def terminal(
        self,
        lines: list[str],
        name: str = "term",
        title: str = "keycensus-demo — zsh",
        highlight: list[int] | None = None,
        font: int = 26,
        cmd: str | None = None,
        cwd: str | None = None,
    ) -> str:
        """lines: already-escaped HTML lines. cmd: a keycensus command that needs no running system, whose output
        this screen shows; CI then notices when that output changes."""
        hl = set(highlight or [])
        rows = "\n".join(f'<span class="hl">{ln}</span>' if i in hl else ln for i, ln in enumerate(lines))
        body = (
            f'<div class="win"><div class="bar"><span class="dot" style="background:#ff5f57"></span>'
            f'<span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840">'
            f'</span><span class="t">{html.escape(title)}</span></div>'
            f'<div class="term" style="font-size:{font}px">{rows}</div></div>'
        )
        deps = [{"kind": "cmd", "cmd": cmd, **({"cwd": cwd} if cwd else {})}] if cmd else []
        return self._shoot(body, name, deps=deps, content="\n".join(lines))

    def file(
        self,
        label: str,
        text: str,
        name: str = "file",
        highlight: list[int] | None = None,
        first: int = 1,
        font: int = 25,
        src: str | None = None,
    ) -> str:
        """src: the repository file the text comes from (lines first..), so CI notices when they change."""
        hl = set(highlight or [])
        out = []
        for i, raw in enumerate(text.rstrip("\n").split("\n"), start=first):
            out.append(
                f'<div class="ln{" hl" if i in hl else ""}"><span class="n">{i}</span>'
                f"<span>{yaml_colour(raw)}</span></div>"
            )
        body = (
            f'<div class="win"><div class="bar"><span class="dot" style="background:#ff5f57"></span>'
            f'<span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840">'
            f'</span><span class="t">{html.escape(label)}</span></div>'
            f'<div class="file" style="font-size:{font}px">{"".join(out)}</div></div>'
        )
        n = len(text.rstrip("\n").split("\n"))
        deps = [{"kind": "lines", "file": src, "first": first, "last": first + n - 1}] if src else []
        return self._shoot(body, name, deps=deps, content=text)

    # ------------------------------------------------------------------ the real report
    def _report(self, path: Path, width: int):
        key = f"{path}:{width}"
        if key not in self._report_pages:
            p = self.browser.new_page(viewport={"width": width, "height": 900}, device_scale_factor=2)
            p.goto(Path(path).resolve().as_uri())
            p.evaluate("document.fonts.ready")
            p.evaluate("""() => { document.querySelectorAll('details').forEach(d => d.open = true) }""")
            self._report_pages[key] = p
        return self._report_pages[key]

    def report(
        self,
        path: Path,
        start: str,
        name: str = "report",
        height: int | None = None,
        end: str | None = None,
        boxes: list[tuple[str, str]] | None = None,
        url: str = "",
        width: int = 1100,
        open_details: bool = True,
        offset: int = 0,
        js: str | None = None,
    ) -> str:
        """A region of the real HTML report in a browser window.

        start / end: CSS selectors (or 'h2:Findings' for the h2 whose text starts with Findings). The region runs
        from start's top to end's top, or `height` CSS px. boxes: (selector, note) pairs to outline.
        """
        p = self._report(path, width)
        if js:
            p.evaluate(js)
        top = self._box(p, start)["y"] - 14 + offset
        if end:
            bottom = self._box(p, end)["y"] - 10
        else:
            bottom = top + (height or 700)
        clip = {"x": 0, "y": top, "width": width, "height": bottom - top}
        shot = self.out / "_tmp_report.png"
        p.screenshot(path=str(shot), clip=clip, full_page=True)
        rects = []
        for sel, note in boxes or []:
            b = self._box(p, sel)
            rects.append((b["x"], b["y"] - top, b["width"], b["height"], note))
        import base64

        data = base64.b64encode(shot.read_bytes()).decode()
        inner_w = W - 160
        scale = inner_w / width
        overlay = ""
        for x, y, w, h, note in rects:
            x, y, w, h = (v * scale for v in (x, y, w, h))
            overlay += (
                f'<div class="box" style="left:{x - 8:.0f}px;top:{y - 8:.0f}px;width:{w + 16:.0f}px;'
                f'height:{h + 16:.0f}px"></div>'
            )
            if note:
                overlay += f'<div class="note" style="left:{x - 8:.0f}px;top:{max(0, y - 56):.0f}px">{note}</div>'
        body = (
            f'<div class="win browser"><div class="bar"><span class="dot" style="background:#ff5f57"></span>'
            f'<span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840">'
            f'</span><span class="url">{html.escape(url or "localhost:9742/report.html")}</span></div>'
            f'<div class="page"><img src="data:image/png;base64,{data}">{overlay}</div></div>'
        )
        shot.unlink()
        text = p.evaluate(f"""() => {{ const r = []; for (const e of document.body.querySelectorAll('h2,h3,th,td,p,li,div.n,div.l'))
            {{ const b = e.getBoundingClientRect(); const y = b.top + window.scrollY;
               if (y >= {top} && y < {bottom}) r.push(e.innerText) }} return r.join('\\n') }}""")
        dep = {
            "kind": "template",
            "file": "keycensus/templates/report.html",
            "start": start,
            **({"end": end} if end else {}),
        }
        return self._shoot(body, name, cls="light", content=text, deps=[dep])

    @staticmethod
    def _box(p, sel: str) -> dict:
        if sel.startswith("h2:") or sel.startswith("h3:"):
            tag, text = sel.split(":", 1)
            loc = p.locator(tag).filter(has_text=re.compile("^" + re.escape(text)))
        elif sel.startswith("text:"):
            loc = p.get_by_text(sel[5:], exact=False)
        else:
            loc = p.locator(sel)
        if loc.count() == 0:
            raise LookupError(f"{sel!r} is not in the report: the scan behind it found nothing to show there")
        loc = loc.first
        loc.scroll_into_view_if_needed()
        b = loc.bounding_box()
        sy = p.evaluate("window.scrollY")
        return {"x": b["x"], "y": b["y"] + sy, "width": b["width"], "height": b["height"]}

    def web(
        self,
        url: str,
        name: str = "web",
        wait: str | None = None,
        width: int = 1600,
        js: str | None = None,
        full: bool = False,
    ) -> str:
        p = self.browser.new_page(
            viewport={"width": width, "height": int(width * 9 / 16)}, device_scale_factor=W / width
        )
        p.goto(url)
        if wait:
            p.wait_for_function(wait, timeout=30000)
        p.evaluate("document.fonts.ready")
        if js:
            p.evaluate(js)
            p.wait_for_timeout(300)
        path = self._name(name)
        p.screenshot(path=str(path), full_page=full)
        p.close()
        local = url.split("#")[0].removeprefix("file://")
        deps = [{"kind": "file", "file": str(Path(local).relative_to(REPO))}] if local.startswith(str(REPO)) else []
        for d in deps:
            d["sha"] = fingerprint(d)
        self.meta[path.name] = {"deps": deps, "content": sha(path.read_bytes())}
        return path.name


# ---------------------------------------------------------------------- text helpers
def yaml_colour(line: str) -> str:
    e = html.escape(line)
    m = re.match(r"^(\s*(?:- )?)([\w\-./]+)(:)(.*)$", e)
    comment = ""
    if "#" in e:
        idx = e.find(" #") if " #" in e else (0 if e.lstrip().startswith("#") else -1)
        if e.lstrip().startswith("#"):
            return f'<span class="cm">{e}</span>'
        if idx > 0:
            e, comment = e[:idx], f'<span class="cm">{e[idx:]}</span>'
            m = re.match(r"^(\s*(?:- )?)([\w\-./]+)(:)(.*)$", e)
    if m:
        val = m.group(4)
        val = re.sub(r"(&quot;.*?&quot;|&#x27;.*?&#x27;)", r'<span class="s">\1</span>', val)
        return f'{m.group(1)}<span class="k">{m.group(2)}</span>{m.group(3)}<span class="v">{val}</span>{comment}'
    return e + comment


SEV = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info"}


def colourise(line: str) -> str:
    e = html.escape(line)
    e = re.sub(
        r"\[(critical|high|medium|low|info)( *)\]",
        lambda m: f'[<span class="{SEV[m.group(1)]}">{m.group(1)}</span>{m.group(2)}]',
        e,
    )
    e = re.sub(
        r"\b(critical|high|medium|low|info)=(\d+)",
        lambda m: f'<span class="{SEV[m.group(1)]}">{m.group(1)}={m.group(2)}</span>',
        e,
    )
    e = re.sub(r"(?<=\d )(complete)\b|(?<=: )(complete)\b", lambda m: f'<span class="ok">{m.group(0)}</span>', e)
    return e


def prompt(cmd: str) -> str:
    return f'<span class="p">$</span> <span class="c">{html.escape(cmd)}</span>'


def write_episode(screens: Screens, meta: dict, segments: list[dict]) -> None:
    """episode.json for build.py, beside the screens; the drift entries go to the manifest via capture/run.py."""
    for seg in segments:
        m = screens.meta[seg["image"]]
        extra = seg.pop("deps", [])
        for d in extra:
            d["sha"] = fingerprint(d)
        seg["deps"] = m["deps"] + extra
        seg["content"] = m["content"]
    path = screens.out.parent / "episode.json"
    path.write_text(json.dumps({**meta, "segments": segments}, indent=1, ensure_ascii=False) + "\n")


DOC_CSS = """
.md{font:400 25px/1.6 Inter,sans-serif;color:#1f2328;padding:34px 48px 40px}
.md h2{font:700 38px Inter;margin:0 0 18px;padding-bottom:10px;border-bottom:1px solid #d8dee4}
.md h3{font:700 30px Inter;margin:26px 0 12px}
.md p{margin:0 0 16px} .md ul{margin:0 0 16px 30px}
.md code{font:21px 'DejaVu Sans Mono',monospace;background:#eff2f5;color:#1f2328;padding:2px 6px;border-radius:6px}
.md pre{background:#f6f8fa;border-radius:10px;padding:18px 22px;margin:0 0 18px;overflow:hidden}
.md pre code{background:none;padding:0;font-size:20px;line-height:1.3;white-space:pre}
.md table{border-collapse:collapse;margin:0 0 18px;font-size:21px;line-height:1.45;width:100%}
.md th,.md td{border:1px solid #d0d7de;padding:8px 12px;text-align:left;vertical-align:top}
.md th{background:#f6f8fa;font-weight:700}
.md a{color:#0969da;text-decoration:none}
"""


def _doc(
    self,
    path,
    heading: str,
    name: str = "doc",
    upto: str | None = None,
    url: str = "",
    drop: list[str] | None = None,
    font: int = 25,
) -> str:
    import markdown

    md = doc_section(path, heading, upto)
    for d in drop or []:
        md = md.replace(d, "")
    body_html = markdown.markdown(md, extensions=["tables", "fenced_code"])
    body_html = re.sub(r"<h1>", "<h2>", body_html).replace("</h1>", "</h2>")
    u = url or f"github.com/FlavioImbertDomingos/keycensus/blob/main/{Path(path).resolve().relative_to(REPO)}"
    body = (
        f'<style>{DOC_CSS}</style><div class="win browser"><div class="bar"><span class="dot" style="background:#ff5f57">'
        f'</span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840">'
        f'</span><span class="url">{html.escape(u)}</span></div><div class="page md" style="font-size:{font}px">'
        f"{body_html}</div></div>"
    )
    rel = str(Path(path).resolve().relative_to(REPO))
    dep = {"kind": "doc", "file": rel, "section": heading, **({"upto": upto} if upto else {})}
    return self._shoot(body, name, cls="light", deps=[dep], content=md)


Screens.doc = _doc
