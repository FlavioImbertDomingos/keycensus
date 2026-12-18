"""Shared bits for the episode scripts: where things are, and helpers to turn command output into terminal lines."""

from __future__ import annotations

import html
import re
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from capture import Screens, colourise, prompt, write_episode  # noqa: E402,F401

TRAINING = Path(__file__).resolve().parents[1]
REPO = TRAINING.parent
WORK = TRAINING / ".work"
EPISODES = WORK / "episodes"  # build.py reads episode.json and screens/ from here
REPORT = WORK / "demo-out/report.html"
FULL = WORK / "full-out/report.html"
HOSTS = WORK / "hosts-out/report.html"
SAMPLE = WORK / "sample_report.html"
DEMO_CONFIG = REPO / "config/keycensus.demo.yml"
COLS = 104

# Paths inside the container, shown the way a reader would type them
SHOWN = [("/work/demo-out", "/out"), ("/work/full-out/", "out/"), ("/work/full-out", "out"),
         ("/work/hosts-out", "out"), ("/work/after", "out"), ("/work/base/", "last/")]  # fmt: skip


def work(name: str) -> str:
    """A file the estate step wrote, with container paths shown as a reader would type them."""
    text = (WORK / name).read_text().rstrip("\n")
    for a, b in SHOWN:
        text = text.replace(a, b)
    return text


def wrap(text: str, cols: int = COLS) -> list[str]:
    out = []
    for line in text.split("\n"):
        if len(line) <= cols:
            out.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        out += textwrap.wrap(line, cols, subsequent_indent=" " * (indent + 2), break_on_hyphens=False)
    return out


def term_lines(cmd: str | None, output: str, cols: int = COLS, dim_logs: bool = True) -> list[str]:
    lines = [prompt(cmd)] if cmd else []
    for ln in wrap(output, cols):
        if dim_logs and re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ ", ln):
            lines.append(f'<span class="dim">{html.escape(ln)}</span>')
        else:
            lines.append(colourise(ln))
    return lines


def find(lines: list[str], text: str, start: int = 0) -> int:
    """Index of the first line containing text (in the rendered HTML), so slices survive new output lines."""
    for i in range(start, len(lines)):
        if text in lines[i]:
            return i
    raise ValueError(f"no line contains {text!r}")


def seg(image: str, text: str, chapter: str | None = None, deps: list[dict] | None = None) -> dict:
    d = {"image": image, "text": " ".join(text.split())}
    if chapter:
        d["chapter"] = chapter
    if deps:
        d["deps"] = deps
    return d


def lines_of(path: Path, start: int, end: int) -> str:
    return "\n".join(Path(path).read_text().split("\n")[start - 1 : end])


def lines_with(path: Path, first: str, last: str) -> tuple[str, int]:
    """The lines from the one starting with `first` to the one starting with `last`, and the first line number."""
    rows = Path(path).read_text().split("\n")
    a = next(i for i, r in enumerate(rows) if r.strip().startswith(first))
    b = next(i for i in range(a, len(rows)) if rows[i].strip().startswith(last))
    return "\n".join(rows[a : b + 1]), a + 1


def hl(text: str, first: int, *needles: str) -> list[int]:
    """Line numbers (counting from `first`) of the lines that contain any of the needles."""
    return [first + i for i, row in enumerate(text.split("\n")) if any(n in row for n in needles)]


def term_hl(lines: list[str], *needles: str) -> list[int]:
    """Indexes of terminal lines that contain any of the needles."""
    return [i for i, row in enumerate(lines) if any(n in row for n in needles)]
