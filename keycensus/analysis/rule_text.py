"""What each rule means, for outputs that describe rules on their own (SARIF's fullDescription).

The text comes from the rule table in docs/POLICY.md, so the documentation stays the one place each rule is
explained. The package cannot read the docs at run time (they are not in the wheel), so the table is copied
into keycensus/data/rule-descriptions.json:

    python -m keycensus.analysis.rule_text docs/POLICY.md

A test fails when the two differ, or when a rule in the default pack has no row.
"""

from __future__ import annotations

import json
import re
import sys
from functools import cache
from importlib import resources
from pathlib import Path

_ROW = re.compile(r"^\| `([a-z0-9-]+)`((?: / `[a-z0-9-]+`)*) \| (.+?) \| ([^|]+) \| ([^|]*) \|\s*$")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def extract(markdown: str) -> dict[str, dict[str, str]]:
    """{rule id: {markdown, text, default}} from the `## Rules` table."""
    try:
        section = markdown.split("\n## Rules\n", 1)[1].split("\n## ", 1)[0]
    except IndexError as exc:
        raise ValueError("no '## Rules' section") from exc
    out: dict[str, dict[str, str]] = {}
    for line in section.splitlines():
        m = _ROW.match(line)
        if not m or m.group(1) == "Rule id":
            continue
        ids = [m.group(1)] + re.findall(r"`([a-z0-9-]+)`", m.group(2))
        md = m.group(3).strip()
        text = _LINK.sub(r"\1", md).replace("`", "")
        for rid in ids:
            out.setdefault(rid, {"markdown": md, "text": text, "default": m.group(4).strip()})
    return out


@cache
def descriptions() -> dict[str, dict[str, str]]:
    raw = resources.files("keycensus").joinpath("data", "rule-descriptions.json").read_text(encoding="utf-8")
    return json.loads(raw)


def describe(rule_id: str) -> dict[str, str] | None:
    return descriptions().get(rule_id)


def main(argv: list[str]) -> int:
    src = Path(argv[1] if len(argv) > 1 else "docs/POLICY.md")
    out = Path(__file__).resolve().parent.parent / "data" / "rule-descriptions.json"
    data = extract(src.read_text(encoding="utf-8"))
    out.write_text(json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(data)} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
