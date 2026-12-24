"""Every text file keycensus reads or writes names its encoding. Without it Python uses the locale's, which is
cp1252 on Windows: a report with an arrow or an em dash then fails to write, and a UTF-8 config fails to read."""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "keycensus"
NOT_FILES = {"conn", "token", "tarfile", "gzip", "zipfile", "webbrowser", "os"}  # .open() that is not a file


def _text_io_without_encoding(tree: ast.AST) -> list[int]:
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call) or any(k.arg == "encoding" for k in n.keywords):
            continue
        f = n.func
        if isinstance(f, ast.Attribute) and f.attr in ("read_text", "write_text"):
            out.append(n.lineno)
        elif (isinstance(f, ast.Name) and f.id == "open") or (
            isinstance(f, ast.Attribute) and f.attr == "open" and not (isinstance(f.value, ast.Name)
                                                                       and f.value.id in NOT_FILES)):  # fmt: skip
            pos = 1 if isinstance(f, ast.Name) else 0
            mode = n.args[pos] if len(n.args) > pos else next((k.value for k in n.keywords if k.arg == "mode"), None)
            if mode is None or (
                isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "b" not in mode.value
            ):
                out.append(n.lineno)
    return out


def test_every_text_read_and_write_names_utf8():
    bad = []
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        bad += [f"{path.relative_to(PACKAGE.parent)}:{line}" for line in _text_io_without_encoding(tree)]
    assert not bad, "text I/O without encoding=: " + ", ".join(bad)
