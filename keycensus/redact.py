"""`--redact-paths`: replace file paths in the outputs with stable surrogates, for a CBOM that leaves the site.

    keycensus scan -c keycensus.yml -o out --redact-paths [--redact-map ~/paths.json]

Every path a local source reports (a key file, a keystore, a source file with a crypto call, the folders
in the config, the git working tree a key is in) becomes `path:<16 hex>` in every output file: the
inventory, the CBOM, the CSV, the report, SARIF and the diff. The surrogate is the SHA-256 of the path, so
the same file has the same surrogate in every scan and diffs between redacted scans still line up.

A plain hash of a guessable path (/etc/ssl/private/server.key) can be guessed back by hashing candidates.
Set KEYCENSUS_REDACT_KEY to any secret and the surrogate is an HMAC-SHA-256 under it instead; keep the
same secret to keep the surrogates stable. `--redact-map FILE` writes the surrogate-to-path table for your
own use (keep it out of the folder you hand over).

What stays: certificate subjects and issuers, key labels in HSMs and KMS, host names of TLS endpoints,
file names inside keystore aliases. Redaction is for the layout of the file system, not for everything.
The redacted inventory.json still works as a --baseline for the next redacted scan.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
from pathlib import Path

from .model import Inventory

LOCAL_TYPES = {"pem", "files", "code"}
KEY_ENV = "KEYCENSUS_REDACT_KEY"


def surrogate(path: str, key: bytes | None = None) -> str:
    raw = path.encode()
    digest = hmac.new(key, raw, hashlib.sha256).hexdigest() if key else hashlib.sha256(raw).hexdigest()
    return f"path:{digest[:16]}"


def collect_paths(inv: Inventory, config=None) -> set[str]:
    """Every file system path the local sources of this inventory report."""
    paths: set[str] = set()
    local = {s.name for s in inv.sources if s.type in LOCAL_TYPES}
    for a in inv.assets:
        for use in (a.extra or {}).get("compose") or []:  # the folders in the to-do list's Docker commands
            paths.update(str(p) for p in [use.get("folder"), *(use.get("files") or [])] if p)
        if a.source not in local:
            continue
        for v in (a.location, str(a.native_id).split("#", 1)[0]):
            if v and ("/" in v or "\\" in v):
                paths.add(v)
        ex = a.extra or {}
        for k in ("git_worktree", "repository", "file"):
            if ex.get(k):
                paths.add(str(ex[k]))
        for occ in ex.get("occurrences") or []:
            if isinstance(occ, dict) and occ.get("file"):
                paths.add(str(occ["file"]))
        for scope in ex.get("coverage_scope") or []:
            kind, _, value = str(scope).partition(":")
            if kind in ("paths", "files") and value:
                paths.add(value)
    for s in inv.sources:
        if s.name in local:
            for row in s.coverage.ignored + s.coverage.unresolved:
                if row.get("file"):
                    paths.add(str(row["file"]))
            for gap_id in s.coverage.gap_ids:
                _, _, target = gap_id.partition(":")
                if "/" in target or "\\" in target:
                    paths.add(target)
    for src in getattr(config, "sources", None) or []:
        if src.type in LOCAL_TYPES:
            roots = src.options.get("paths") or []
            for r in [roots] if isinstance(roots, str) else roots:
                paths.add(str(r))
                paths.add(str(Path(r).expanduser()))
    return {p for p in paths if len(p) > 1}


def table(paths: set[str], key: bytes | None = None) -> dict[str, str]:
    """path -> surrogate."""
    return {p: surrogate(p, key) for p in paths}


def _variants(path: str, cwd: Path | None = None) -> list[str]:
    """The spellings a path takes in the output files: as is, as a file:// URI and relative to the working
    directory (SARIF), each also JSON-escaped and HTML-escaped."""
    forms = [path]
    p = Path(path)
    if p.is_absolute():
        resolved = p.resolve()
        forms.append(resolved.as_uri())
        try:
            rel = resolved.relative_to((cwd or Path.cwd()).resolve()).as_posix()
            if "/" in rel:  # a bare file name is too short to replace safely
                forms.append(rel)
        except ValueError:
            pass
    out = []
    for f in forms:
        out += [f, json.dumps(f)[1:-1], html.escape(f, quote=True)]
    return list(dict.fromkeys(out))


def _pairs(mapping: dict[str, str]) -> list[tuple[str, str]]:
    """Every spelling of every path with its surrogate, longest first, so a file is replaced before its folder."""
    return sorted(((v, s) for p, s in mapping.items() for v in _variants(p)), key=lambda vs: -len(vs[0]))


def _replace(text: str, pairs: list[tuple[str, str]]) -> tuple[str, int]:
    total = 0
    for variant, sur in pairs:
        n = text.count(variant)
        if n:
            text = text.replace(variant, sur)
            total += n
    return text, total


def redact_text(text: str, mapping: dict[str, str]) -> str:
    """One string, such as a JSON answer `keycensus mcp` is about to send."""
    return _replace(text, _pairs(mapping))[0]


def apply(out_dir: str | Path, names: list[str], mapping: dict[str, str]) -> int:
    """Rewrite the named output files in place. Returns how many replacements were made."""
    out = Path(out_dir)
    pairs = _pairs(mapping)
    total = 0
    for name in names:
        f = out / name
        if not f.is_file():
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        text, n = _replace(text, pairs)
        total += n
        f.write_text(text, encoding="utf-8")
    return total


def key_from_env() -> bytes | None:
    v = os.environ.get(KEY_ENV)
    return v.encode() if v else None
