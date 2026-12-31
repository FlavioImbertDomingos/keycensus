"""Several scans' inventory.json files as one inventory (`keycensus merge`).

Each scan is reloaded in full, so nothing a collector recorded is lost on the way: a CBOM read back through the
`cbom` source keeps only what CycloneDX and a few properties carry. Each source is renamed `<part>: <source>`,
because two servers scanned with the same config use the same source names, and the policy is applied again to
the merged inventory, so rules that look across assets (a chain on one host, its root on another) see all of it.
What a source could not reach, and when each asset was last observed, stay as the scans recorded them.

Links to applications, CMDB owners and observed use are not merged: they come from a config file. Run
`keycensus link` on the result, or put them in one scan.
"""

from __future__ import annotations

from pathlib import Path

from .analysis.policy import Policy
from .config import Config
from .diff import load_inventory_dict
from .model import Inventory, SourceResult
from .scanner import finish


def parse_part(text: str) -> tuple[str, Path]:
    """`web1=out/web1/inventory.json`, or a path alone, named after the folder that holds it."""
    name, sep, rest = text.partition("=")
    if sep and name and "/" not in name and "\\" not in name:
        path = Path(rest)
    else:
        name, path = "", Path(text)
    if path.is_dir():
        path = path / "inventory.json"
    return name or path.resolve().parent.name, path


def results(parts: list[tuple[str, Path]]) -> list[SourceResult]:
    """Every source of every part, renamed `<part>: <source>`."""
    seen: dict[str, Path] = {}
    out: list[SourceResult] = []
    for name, path in parts:
        if name in seen:
            raise ValueError(f"two parts are named {name!r} ({seen[name]} and {path}): give one a name, NAME=PATH")
        seen[name] = path
        try:
            inv = Inventory.from_dict(load_inventory_dict(path))
        except (OSError, KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"{path}: not an inventory.json keycensus wrote ({exc})") from exc
        for src in inv.sources:
            src.name = f"{name}: {src.name}"
            for a in src.assets:
                a.source = src.name
                a.applications = []
                a.observed_use = None
            out.append(src)
    return out


def merge(parts: list[tuple[str, Path]], policy: Policy) -> Inventory:
    return finish(Config(sources=[]), policy, results(parts))
