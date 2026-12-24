"""Collector: how each git repository signs its commits and tags (source type `git`).

    - name: repos
      type: git
      paths: [/srv/git/payments-api, /srv/git]   # a repository, or a folder of repositories
      since: 365d             # the window of commits counted (days), or a date: 2026-01-01
      refs: head              # head: the checked-out branch; all: every local branch and tag
      max_commits: 20000      # per repository, newest first
      depth: 2                # how deep to look for repositories under a folder

For each repository: one `protocol` asset (protocol `git signing`) with the commits in the window
counted by how they are signed (unsigned, or by key algorithm: RSA-4096, Ed25519, ML-DSA-65 …),
the same counts month by month, and the annotated tags; and one `key` asset per signing key seen,
with the repositories, commit and tag counts, first and last use, the hashes its signatures used
and the committers who used it. Keys listed in an SSH allowed-signers file
(`gpg.ssh.allowedSignersFile`, or `.allowed_signers` / `.gitsigners` in the repository) are listed
too, so a key that is allowed but never used shows up.

Read only: git runs with `rev-list`, `cat-file` and `for-each-ref`, which never fetch, change refs
or run hooks, with `safe.directory=*` so repositories owned by another account can be read.
Signatures are described, not verified (see git_signatures.py).
"""

from __future__ import annotations

import base64
import logging
import os
import re
import shutil
import subprocess
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..model import KIND_KEY, KIND_PROTOCOL, STATE_ACTIVE, CryptoAsset
from . import git_signatures as gs
from .base import GAP_UNAVAILABLE, Collector, CollectorError, gap_kind
from .keyfiles import KeyfileError, _ssh_key_fields

log = logging.getLogger(__name__)
_SIG_HEADERS = (b"gpgsig ", b"gpgsig-sha256 ")
_PERSON = re.compile(rb"^(.*?) <([^>]*)> (\d+) ([+-]\d{4})$")
_ALLOWED_KEY = re.compile(r"((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]{40,})")


def _since(value: Any) -> datetime:
    s = str(value or "365d").strip()
    m = re.fullmatch(r"(\d+)\s*d", s)
    if m:
        return datetime.now(UTC) - timedelta(days=int(m.group(1)))
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise ValueError(f"since: {s!r} is neither a number of days (365d) nor a date (2026-01-01)") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _is_repo(p: Path) -> bool:
    return (p / ".git").exists() or ((p / "HEAD").is_file() and (p / "objects").is_dir())


def find_repositories(root: Path, depth: int) -> list[Path]:
    if _is_repo(root):
        return [root]
    out: list[Path] = []
    if depth <= 0 or not root.is_dir():
        return out
    try:
        children = sorted(c for c in root.iterdir() if c.is_dir() and not c.name.startswith("."))
    except OSError:
        return out
    for c in children:
        out.extend(find_repositories(c, depth - 1))
    return out


class _Git:
    def __init__(self, repo: Path, timeout: float):
        self.repo, self.timeout = repo, timeout
        self.env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                    "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}  # fmt: skip

    def run(self, *args: str, stdin: bytes | None = None) -> bytes:
        cmd = ["git", "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-C", str(self.repo), *args]
        res = subprocess.run(cmd, input=stdin, capture_output=True, timeout=self.timeout, env=self.env, check=False)  # noqa: S603
        if res.returncode != 0:
            raise CollectorError(res.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
        return res.stdout

    def objects(self, shas: list[str]) -> dict[str, bytes]:
        if not shas:
            return {}
        out: dict[str, bytes] = {}
        data = self.run("cat-file", "--batch", stdin=("\n".join(shas) + "\n").encode())
        i = 0
        while i < len(data):
            nl = data.index(b"\n", i)
            head = data[i:nl].split()
            if len(head) < 3:  # "<sha> missing"
                i = nl + 1
                continue
            size = int(head[2])
            out[head[0].decode()] = data[nl + 1 : nl + 1 + size]
            i = nl + 1 + size + 1
        return out


def _headers(obj: bytes) -> tuple[dict[bytes, bytes], bytes]:
    """An object's headers (continuation lines joined) and its message."""
    head, _, message = obj.partition(b"\n\n")
    headers: dict[bytes, bytes] = {}
    last = None
    for line in head.split(b"\n"):
        if line.startswith(b" ") and last is not None:
            headers[last] += b"\n" + line[1:]
        else:
            k, _, v = line.partition(b" ")
            last = k
            headers[k] = v
    return headers, message


def _when(person: bytes | None) -> tuple[str | None, datetime | None]:
    m = _PERSON.match(person) if person else None
    if not m:
        return None, None
    return m.group(2).decode("utf-8", "replace"), datetime.fromtimestamp(int(m.group(3)), UTC)


class _Key:
    def __init__(self, sig: gs.Signature):
        self.sig = sig
        self.commits = 0
        self.tags = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.hashes: set[str] = set()
        self.signers: set[str] = set()
        self.repos: set[str] = set()
        self.allowed: list[str] = []

    def saw(self, sig: gs.Signature, when: datetime | None, who: str | None, repo: str, tag: bool) -> None:
        if tag:
            self.tags += 1
        else:
            self.commits += 1
        if sig.hash:
            self.hashes.add(sig.hash)
        if who and len(self.signers) < 20:
            self.signers.add(who)
        self.repos.add(repo)
        if when:
            self.first = min(self.first or when, when)
            self.last = max(self.last or when, when)


class GitCollector(Collector):
    type_name = "git"

    def collect(self) -> list[CryptoAsset]:
        paths = self.opt.get("paths") or []
        if not paths:
            raise ValueError("git collector needs 'paths'")
        if shutil.which("git") is None:
            self.coverage.expect("repositories", len(paths))
            for p in paths:
                self.coverage.gap("repositories", str(p), "git is not installed", GAP_UNAVAILABLE)
            return []
        since = _since(self.opt.get("since"))
        all_refs = str(self.opt.get("refs", "head")).lower() == "all"
        max_commits = int(self.opt.get("max_commits", 20000))
        depth = int(self.opt.get("depth", 2))
        timeout = float(self.opt.get("timeout", 300))
        repos: list[Path] = []
        for p in paths:
            root = Path(os.path.expanduser(str(p)))
            found = find_repositories(root, depth)
            if not found:
                self.coverage.expect("repositories", 1)
                self.coverage.gap("repositories", str(root), "no git repository here", GAP_UNAVAILABLE)
            repos.extend(found)
        self.coverage.expect("repositories", len(repos))
        keys: dict[str, _Key] = {}
        out: list[CryptoAsset] = []
        for repo in repos:
            try:
                out.append(self._repository(_Git(repo, timeout), since, all_refs, max_commits, keys))
                self.coverage.ok("repositories")
            except (CollectorError, OSError, subprocess.TimeoutExpired) as exc:
                log.warning("[%s] %s: %s", self.name, repo, exc)
                self.coverage.gap("repositories", str(repo), exc, gap_kind(exc))
        out.extend(self._key_asset(k) for k in keys.values())
        return out

    # ------------------------------------------------------------ one repository
    def _repository(self, git: _Git, since: datetime, all_refs: bool, max_commits: int,
                    keys: dict[str, _Key]) -> CryptoAsset:  # fmt: skip
        repo = str(git.repo)
        try:
            shas = git.run("rev-list", "--all" if all_refs else "HEAD", f"--since={int(since.timestamp())}",
                           f"--max-count={max_commits}").decode().split()  # fmt: skip
        except CollectorError as exc:
            if "unknown revision" in str(exc) or "bad revision" in str(exc):
                shas = []  # an empty repository
            else:
                raise
        by_kind: Counter[str] = Counter()
        by_alg: Counter[str] = Counter()
        monthly: dict[str, Counter[str]] = defaultdict(Counter)
        unreadable = 0
        for _sha, obj in git.objects(shas).items():
            headers, _ = _headers(obj)
            who, when = _when(headers.get(b"committer"))
            block = next((headers[h.strip()] for h in _SIG_HEADERS if h.strip() in headers), None)
            month = when.strftime("%Y-%m") if when else "unknown"
            if block is None:
                by_kind["unsigned"] += 1
                monthly[month]["unsigned"] += 1
                continue
            try:
                sig = gs.parse(block.decode("utf-8", "replace"))
            except gs.SignatureError:
                unreadable += 1
                monthly[month]["unreadable"] += 1
                continue
            by_kind[sig.kind] += 1
            by_alg[sig.label] += 1
            monthly[month][sig.label] += 1
            self._saw(keys, sig, when, who, repo, tag=False)
        tags = self._tags(git, keys, repo)
        signed = sum(n for k, n in by_kind.items() if k != "unsigned")
        info = {
            "repository": repo,
            "since": since.date().isoformat(),
            "refs": "all" if all_refs else "head",
            "commits": len(shas),
            "commits_truncated": len(shas) >= max_commits,
            "signed": signed,
            "unsigned": by_kind.get("unsigned", 0),
            "unreadable_signatures": unreadable,
            "by_format": {k: v for k, v in by_kind.items() if k != "unsigned"},
            "by_algorithm": dict(by_alg.most_common()),
            "monthly": {m: dict(c) for m, c in sorted(monthly.items())},
            "tags": tags,
        }
        allowed = self._allowed_signers(git, keys, repo)
        if allowed is not None:
            info["allowed_signers_file"] = allowed
        share = f"{signed} of {len(shas)} commits signed" if shas else "no commits in the window"
        return self.asset(
            kind=KIND_PROTOCOL,
            name=f"{git.repo.name} (git signing)",
            native_id=f"git:{repo}",
            protocol="git signing",
            state=STATE_ACTIVE,
            location=repo,
            algorithm=by_alg.most_common(1)[0][0] if by_alg else None,
            extra={"git_signing": info, "note": share},
        )

    def _saw(self, keys, sig: gs.Signature, when, who, repo: str, tag: bool) -> None:
        kid = f"{sig.kind}:{sig.key_id or sig.label}"
        if kid not in keys:
            keys[kid] = _Key(sig)
        keys[kid].saw(sig, when, who, repo, tag)

    def _tags(self, git: _Git, keys: dict[str, _Key], repo: str) -> dict[str, Any]:
        refs = git.run("for-each-ref", "refs/tags", "--format=%(objectname) %(objecttype)").decode().split("\n")
        annotated = [ln.split()[0] for ln in refs if ln.endswith(" tag")]
        lightweight = sum(1 for ln in refs if ln.strip() and not ln.endswith(" tag"))
        signed: Counter[str] = Counter()
        for obj in git.objects(annotated).values():
            headers, message = _headers(obj)
            block = gs.find_block(message.decode("utf-8", "replace"))
            if block is None:
                signed["unsigned"] += 1
                continue
            try:
                sig = gs.parse(block)
            except gs.SignatureError:
                signed["unreadable"] += 1
                continue
            signed[sig.label] += 1
            who, when = _when(headers.get(b"tagger"))
            self._saw(keys, sig, when, who, repo, tag=True)
        return {"annotated": len(annotated), "lightweight": lightweight, "by_algorithm": dict(signed)}

    def _allowed_signers(self, git: _Git, keys: dict[str, _Key], repo: str) -> str | None:
        path = None
        try:
            configured = git.run("config", "--get", "gpg.ssh.allowedSignersFile").decode().strip()
            if configured:
                p = Path(os.path.expanduser(configured))
                path = p if p.is_absolute() else git.repo / p
        except CollectorError:
            pass  # not set
        if path is None:
            path = next((git.repo / n for n in (".allowed_signers", ".gitsigners") if (git.repo / n).is_file()), None)
        if path is None or not path.is_file():
            return None
        for line in path.read_text(errors="replace", encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = _ALLOWED_KEY.search(line)
            if not m:
                continue
            principals = line.split()[0]
            try:
                f = _ssh_key_fields(base64.b64decode(m.group(2)), "public-key", "allowed signer")
            except (KeyfileError, ValueError):
                continue
            sig = gs.Signature("ssh", f.get("algorithm") or "unknown", f.get("key_size"), f.get("curve"), None,
                               f["extra"]["ssh_fingerprint"], {"ssh_key_type": m.group(1)})  # fmt: skip
            kid = f"ssh:{sig.key_id}"
            if kid not in keys:
                keys[kid] = _Key(sig)
            keys[kid].allowed.append(principals)
            keys[kid].repos.add(repo)
        return str(path)

    # ------------------------------------------------------------ one signing key
    def _key_asset(self, k: _Key) -> CryptoAsset:
        s = k.sig
        names = {"gpg": "OpenPGP", "ssh": "SSH", "x509": "X.509"}
        who = sorted(k.signers)[0] if k.signers else (k.allowed[0] if k.allowed else "unknown signer")
        extra: dict[str, Any] = {
            "git_signing_key": True,
            "signature_format": s.kind,
            "repositories": sorted(k.repos),
            "commits_signed": k.commits,
            "tags_signed": k.tags,
            "first_signed": k.first.isoformat() if k.first else None,
            "last_signed": k.last.isoformat() if k.last else None,
            "signature_hashes": sorted(k.hashes),
            "signers": sorted(k.signers),
            **s.extra,
        }
        if k.allowed:
            extra["allowed_signers"] = k.allowed
        if s.kind == "ssh":
            extra["ssh_fingerprint"] = s.key_id
        elif s.kind == "gpg":
            extra["pgp_fingerprint"] = s.key_id
        return self.asset(
            kind=KIND_KEY,
            name=f"{names[s.kind]} signing key {who} ({s.label})",
            native_id=f"git-signing:{s.kind}:{s.key_id or s.label}",
            algorithm=s.algorithm,
            key_size=s.key_size,
            curve=s.curve,
            key_type="public-key",
            purposes=["verify"],
            state=STATE_ACTIVE if k.commits or k.tags else "unknown",
            location=", ".join(sorted(k.repos)[:3]) + (" …" if len(k.repos) > 3 else ""),
            extra=extra,
        )
