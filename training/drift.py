#!/usr/bin/env python3
"""Which training episodes have drifted from the code and docs they show.

    python training/drift.py            # list drifted segments; exit 1 if any
    python training/drift.py --accept   # record the current state as reviewed

training/drift.json lists, for every segment of every episode, what its screen was drawn from: a documentation
section, the output of a command that needs no running systems (keycensus rules, policy diff ...), lines of a
repository file, or a template. The capture step writes it; this script recomputes each fingerprint and names the
segments whose source changed since. The test suite runs it, so a pull request that changes something a video
shows says which episode to look at.

When the video still holds after a change (a reworded paragraph the screen does not show, say), run --accept.
When it does not, change the episode's narration in training/capture/epNN.py if needed, then run
`make training-estate training-capture training-video`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

TRAINING = Path(__file__).resolve().parent
REPO = TRAINING.parent
MANIFEST = TRAINING / "drift.json"


def sha(text: str | bytes) -> str:
    data = text.encode() if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()[:16]


def doc_section(path: Path, heading: str, upto: str | None = None) -> str:
    """A section of a markdown file: from the line with `heading` to the next heading of the same level, or `upto`."""
    lines = Path(path).read_text().split("\n")
    start = next((i for i, l in enumerate(lines) if l.startswith("#") and heading in l), None)
    if start is None:
        start = next(i for i, l in enumerate(lines) if l.startswith(heading))
    level = len(lines[start]) - len(lines[start].lstrip("#")) if lines[start].startswith("#") else 9
    fence = False
    for j in range(start + 1, len(lines)):
        line = lines[j]
        if line.startswith("```"):
            fence = not fence
            continue
        if fence:
            continue
        if upto and ((line.startswith("#") and upto in line) or line.startswith(upto)):
            return "\n".join(lines[start:j])
        if not upto and line.startswith("#") and len(line) - len(line.lstrip("#")) <= level:
            return "\n".join(lines[start:j])
    return "\n".join(lines[start:])


def _selector(sel: str | None) -> re.Pattern | None:
    """Where a capture selector (h2:Findings, h3:Migration order, #theirs, .glance) sits in the report template."""
    if not sel:
        return None
    if sel.startswith(("h2:", "h3:")):
        tag, text = sel.split(":", 1)
        return re.compile(rf"<{tag}\b[^>]*>\s*{re.escape(text)}")
    if sel.startswith("#"):
        return re.compile(rf'id="{re.escape(sel[1:])}"')
    if sel.startswith("."):
        return re.compile(rf'class="[^"]*\b{re.escape(sel[1:])}\b')
    if sel.startswith("text:"):
        return re.compile(re.escape(sel[5:]))
    return None


def template_section(path: Path, start: str, end: str | None = None) -> str:
    """The part of the report template a screen shows: from the line with `start` to the line with `end`, or to
    the next h2. A selector the template does not contain gives the whole template, so nothing is missed."""
    text = Path(path).read_text()
    lines = text.split("\n")
    rx = _selector(start)
    first = next((n for n, line in enumerate(lines) if rx and rx.search(line)), None)
    if first is None:
        return text
    stop = _selector(end) or re.compile(r"<h2\b")
    last = next((n for n in range(first + 1, len(lines)) if stop.search(lines[n])), len(lines))
    return "\n".join(lines[first:last])


def run_cmd(cmd: str, cwd: str | None) -> str:
    """A keycensus command that needs no running system, run the way the estate step ran it."""
    args = cmd.split()
    assert args[0] == "keycensus", cmd
    env = {**os.environ, "COLUMNS": "104", "NO_COLOR": "1"}
    entry = "import sys; from keycensus.cli import main; sys.argv[0] = 'keycensus'; main()"
    res = subprocess.run([sys.executable, "-c", entry, *args[1:]], cwd=REPO / (cwd or ""), env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)  # fmt: skip
    if "Traceback (most recent call last)" in res.stdout:
        raise RuntimeError(f"`{cmd}` crashed:\n{res.stdout[-1500:]}")
    return res.stdout.replace(str(REPO), "<repo>")


def fingerprint(dep: dict) -> str:
    kind = dep["kind"]
    if kind == "doc":
        return sha(doc_section(REPO / dep["file"], dep["section"], dep.get("upto")))
    if kind == "cmd":
        return sha(run_cmd(dep["cmd"], dep.get("cwd")))
    if kind == "lines":
        rows = (REPO / dep["file"]).read_text().split("\n")
        return sha("\n".join(rows[dep["first"] - 1 : dep["last"]]))
    if kind == "file":
        return sha((REPO / dep["file"]).read_bytes())
    if kind == "template":
        return sha(template_section(REPO / dep["file"], dep["start"], dep.get("end")))
    raise ValueError(f"unknown dependency kind {kind}")


def describe(dep: dict) -> str:
    return {"doc": lambda d: f"{d['file']} section {d['section'].strip('# ')!r}",
            "cmd": lambda d: f"the output of `{d['cmd']}`",
            "lines": lambda d: f"{d['file']} lines {d['first']}-{d['last']}",
            "file": lambda d: d["file"],
            "template": lambda d: f"{d['file']} from {d['start']!r}" + (f" to {d['end']!r}" if d.get("end") else "")}[
        dep["kind"]](dep)  # fmt: skip


def check(manifest: dict | None = None) -> list[str]:
    """One line per drifted segment, naming the episode, the screen and what changed."""
    manifest = manifest or json.loads(MANIFEST.read_text())
    out = []
    for ep, data in sorted(manifest["episodes"].items()):
        for i, seg in enumerate(data["segments"], 1):
            for dep in seg.get("deps", []):
                try:
                    now = fingerprint(dep)
                except (OSError, StopIteration, ValueError) as exc:
                    now = f"missing ({exc.__class__.__name__})"
                if now != dep["sha"]:
                    out.append(f"episode {ep} ({data['title']}), segment {i} {seg['image']}: {describe(dep)} changed")
    return out


def accept() -> int:
    manifest = json.loads(MANIFEST.read_text())
    n = 0
    for data in manifest["episodes"].values():
        for seg in data["segments"]:
            for dep in seg.get("deps", []):
                new = fingerprint(dep)
                n += new != dep["sha"]
                dep["sha"] = new
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return n


def main() -> None:
    if "--accept" in sys.argv:
        print(f"accepted {accept()} changed fingerprint(s) in {MANIFEST.relative_to(REPO)}")
        return
    drift = check()
    if not drift:
        print("every episode matches the code and docs it shows")
        return
    print("These parts of the training videos show something that has changed since they were recorded:\n")
    print("\n".join(f"  {d}" for d in drift))
    print(
        "\nWatch those segments. If they still hold: python training/drift.py --accept\n"
        "If not: edit training/capture/epNN.py if the words must change, then\n"
        "        make training-estate training-capture training-video"
    )
    sys.exit(1)


if __name__ == "__main__":
    main()
