"""Collector: the cryptography packages applications depend on (source type `dependencies`).

    - name: deps
      type: dependencies
      paths: [/srv/git/payments-api, /srv/git]   # repositories or folders: lockfiles are found inside
      sboms: [sboms/payments-api.cdx.json]        # CycloneDX JSON SBOMs, optional
      depth: 6                                    # how far below each path to look for lockfiles

Each lockfile and SBOM is read for the packages it pins, and those are matched against a list of
cryptography packages (keycensus/data/crypto-packages.yml): JWT and JOSE libraries, Bouncy Castle,
pycryptodome, node-forge, golang.org/x/crypto, the post-quantum libraries and others. Every match is a
`library` asset with the version in use, what the package is for, the algorithms it brings and, where
the project has published one, the first version with ML-KEM or ML-DSA. The project the lockfile belongs
to is recorded as the asset's consumer (`used_by`, type `application`), so an application of that name
links to it.

| Ecosystem | Read from |
|---|---|
| npm | package-lock.json, npm-shrinkwrap.json, yarn.lock (classic and Berry), pnpm-lock.yaml |
| PyPI | poetry.lock, uv.lock, Pipfile.lock, requirements*.txt (pinned with ==) |
| Maven | gradle.lockfile, pom.xml (versions written in the file or in its properties) |
| Go | go.mod |
| NuGet | packages.lock.json, *.csproj (PackageReference) |
| Cargo | Cargo.lock |
| any | CycloneDX JSON SBOMs: components with a purl |

Nothing is installed, resolved or fetched: only what the files say. A range in a manifest (`^1.2`) is not a
version, so manifests without a lockfile are read only where they pin exact versions.
"""

from __future__ import annotations

import json
import logging
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from ..model import KIND_LIBRARY, STATE_ACTIVE, CryptoAsset
from .base import GAP_UNAVAILABLE, Collector, gap_kind

log = logging.getLogger(__name__)
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Pipfile.lock", "gradle.lockfile", "pom.xml", "go.mod", "packages.lock.json", "Cargo.lock"}  # fmt: skip
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "target", "dist", "build", ".tox", ".gradle"}
PURL_TYPES = {"npm": "npm", "pypi": "pypi", "maven": "maven", "golang": "go", "nuget": "nuget", "cargo": "cargo"}


@cache
def catalogue() -> dict[str, dict[str, dict[str, Any]]]:
    raw = resources.files("keycensus").joinpath("data", "crypto-packages.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    return {eco: {_norm(eco, k): v for k, v in pkgs.items()} for eco, pkgs in data.items()}


def _norm(eco: str, name: str) -> str:
    name = name.strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "nuget":
        return name.lower()
    return name


def version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v.split("+", 1)[0])[:4])


@dataclass
class Pin:
    ecosystem: str
    name: str
    version: str | None
    file: str
    project: str | None


@dataclass
class _Found:
    ecosystem: str
    name: str
    version: str | None
    files: set[str] = field(default_factory=set)
    projects: set[str] = field(default_factory=set)


# ---------------------------------------------------------------- lockfile readers
def _npm_lock(p: Path, project: str | None) -> list[Pin]:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for key, v in (d.get("packages") or {}).items():
        if key and isinstance(v, dict) and v.get("version"):
            out.append(Pin("npm", key.rsplit("node_modules/", 1)[-1], v["version"], str(p), project))
    if not out:  # lockfileVersion 1

        def walk(deps):
            for n, v in (deps or {}).items():
                out.append(Pin("npm", n, v.get("version"), str(p), project))
                walk(v.get("dependencies"))

        walk(d.get("dependencies"))
    return out


_YARN_HEAD = re.compile(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@')


def _yarn_lock(p: Path, project: str | None) -> list[Pin]:
    out, current = [], None
    for line in p.read_text(encoding="utf-8").splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            m = _YARN_HEAD.match(line)
            current = m.group(1) if m else None
        elif current:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                out.append(Pin("npm", current, m.group(1), str(p), project))
                current = None
    return out


def _pnpm_lock(p: Path, project: str | None) -> list[Pin]:
    d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    out = []
    for key in d.get("packages") or {}:
        m = re.match(r"^/?((?:@[^/]+/)?[^@/]+)[@/]([0-9][^(@/]*)", str(key))
        if m:
            out.append(Pin("npm", m.group(1), m.group(2), str(p), project))
    return out


def _toml_packages(p: Path, project: str | None, eco: str) -> list[Pin]:
    d = tomllib.loads(p.read_text(encoding="utf-8"))
    return [Pin(eco, x.get("name", ""), x.get("version"), str(p), project) for x in d.get("package") or []]


def _pipfile_lock(p: Path, project: str | None) -> list[Pin]:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for section in ("default", "develop"):
        for n, v in (d.get(section) or {}).items():
            out.append(Pin("pypi", n, str(v.get("version", "")).lstrip("=") or None, str(p), project))
    return out


def _requirements(p: Path, project: str | None) -> list[Pin]:
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)", line)
        if m:
            out.append(Pin("pypi", m.group(1), m.group(2), str(p), project))
    return out


def _gradle_lock(p: Path, project: str | None) -> list[Pin]:
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([^:#\s]+):([^:\s]+):([^=\s]+)=", line)
        if m:
            out.append(Pin("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), str(p), project))
    return out


def _pom(p: Path, project: str | None) -> list[Pin]:
    root = ET.fromstring(p.read_text(encoding="utf-8"))
    ns = {"m": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
    q = (lambda t: f"m:{t}") if ns else (lambda t: t)
    props = {}
    pe = root.find(q("properties"), ns)
    if pe is not None:
        for el in pe:
            props[el.tag.split("}")[-1]] = (el.text or "").strip()

    def resolve(v: str | None) -> str | None:
        if v is None:
            return None
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v.strip())

    out = []
    for dep in root.iter(f"{{{ns['m']}}}dependency" if ns else "dependency"):
        g, a, v = (dep.find(q(t), ns) for t in ("groupId", "artifactId", "version"))
        if g is None or a is None:
            continue
        ver = resolve(v.text if v is not None else None)
        out.append(Pin("maven", f"{g.text.strip()}:{a.text.strip()}", None if not ver or "${" in ver else ver,
                       str(p), project))  # fmt: skip
    return out


def _go_mod(p: Path, project: str | None) -> list[Pin]:
    out, block = [], False
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.split("//", 1)[0].strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", s) if (block or s.startswith("require ")) else None
        if m:
            out.append(Pin("go", m.group(1), m.group(2), str(p), project))
    return out


def _nuget_lock(p: Path, project: str | None) -> list[Pin]:
    d = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for deps in (d.get("dependencies") or {}).values():
        for n, v in (deps or {}).items():
            out.append(Pin("nuget", n, v.get("resolved"), str(p), project))
    return out


def _csproj(p: Path, project: str | None) -> list[Pin]:
    root = ET.fromstring(p.read_text(encoding="utf-8"))
    out = []
    for el in root.iter():
        if el.tag.split("}")[-1] == "PackageReference" and el.get("Include"):
            ver = el.get("Version") or next((c.text for c in el if c.tag.split("}")[-1] == "Version"), None)
            out.append(Pin("nuget", el.get("Include"), ver, str(p), project or p.stem))
    return out


READERS = {
    "package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock, "poetry.lock": lambda p, pr: _toml_packages(p, pr, "pypi"),
    "uv.lock": lambda p, pr: _toml_packages(p, pr, "pypi"), "Pipfile.lock": _pipfile_lock,
    "gradle.lockfile": _gradle_lock, "pom.xml": _pom, "go.mod": _go_mod, "packages.lock.json": _nuget_lock,
    "Cargo.lock": lambda p, pr: _toml_packages(p, pr, "cargo"),
}  # fmt: skip


def read_lockfile(p: Path, project: str | None = None) -> list[Pin]:
    if p.suffix == ".csproj":
        return _csproj(p, project)
    if p.name.startswith("requirements") and p.suffix == ".txt":
        return _requirements(p, project)
    return READERS[p.name](p, project)


def project_name(folder: Path) -> str:
    """The project's own name where its manifest says it, else the folder's."""
    try:
        if (folder / "package.json").is_file():
            n = json.loads((folder / "package.json").read_text(encoding="utf-8")).get("name")
            if n:
                return str(n)
        if (folder / "pyproject.toml").is_file():
            d = tomllib.loads((folder / "pyproject.toml").read_text(encoding="utf-8"))
            n = (d.get("project") or {}).get("name") or ((d.get("tool") or {}).get("poetry") or {}).get("name")
            if n:
                return str(n)
        if (folder / "go.mod").is_file():
            m = re.search(r"^module\s+(\S+)", (folder / "go.mod").read_text(encoding="utf-8"), re.M)
            if m:
                return m.group(1).rsplit("/", 1)[-1]
    except (OSError, ValueError):
        pass
    return folder.name


def read_sbom(p: Path) -> list[Pin]:
    d = json.loads(p.read_text(encoding="utf-8"))
    project = ((d.get("metadata") or {}).get("component") or {}).get("name")
    out = []

    def walk(comps):
        for c in comps or []:
            purl = str(c.get("purl") or "")
            m = re.match(r"^pkg:([a-z]+)/(.+?)@([^?#]+)", purl)
            if m and m.group(1) in PURL_TYPES:
                eco, path = PURL_TYPES[m.group(1)], unquote(m.group(2))
                name = path.replace("/", ":", 1) if eco == "maven" else path
                out.append(Pin(eco, name, unquote(m.group(3)), str(p), project))
            walk(c.get("components"))

    walk(d.get("components"))
    return out


def find_lockfiles(root: Path, depth: int) -> list[Path]:
    if root.is_file():
        return [root]
    out: list[Path] = []

    def walk(d: Path, left: int) -> None:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        for e in entries:
            if e.is_dir():
                if left > 0 and e.name not in SKIP_DIRS and not e.name.startswith("."):
                    walk(e, left - 1)
            elif (
                e.name in LOCKFILES
                or e.suffix == ".csproj"
                or (e.name.startswith("requirements") and e.suffix == ".txt")
            ):
                out.append(e)

    walk(root, depth)
    return out


# ---------------------------------------------------------------- the collector
class DependenciesCollector(Collector):
    type_name = "dependencies"

    def collect(self) -> list[CryptoAsset]:
        paths = [Path(str(p)).expanduser() for p in self.opt.get("paths") or []]
        sboms = [Path(str(p)).expanduser() for p in self.opt.get("sboms") or []]
        if not paths and not sboms:
            raise ValueError("dependencies collector needs 'paths' or 'sboms'")
        depth = int(self.opt.get("depth", 6))
        files: list[tuple[Path, bool]] = []
        missing: list[Path] = []
        for root in paths:
            if not root.exists():
                missing.append(root)
                continue
            files += [(f, False) for f in find_lockfiles(root, depth)]
        files += [(s, True) for s in sboms]
        self.coverage.expect("files", len(files) + len(missing))
        for root in missing:
            self.coverage.gap("files", str(root), "no such path", GAP_UNAVAILABLE)
        found: dict[tuple[str, str, str | None], _Found] = {}
        cat = catalogue()
        for f, is_sbom in files:
            try:
                pins = read_sbom(f) if is_sbom else read_lockfile(f, project_name(f.parent))
                self.coverage.ok("files")
            except (OSError, ValueError, KeyError, TypeError, ET.ParseError, tomllib.TOMLDecodeError,
                    yaml.YAMLError) as exc:  # fmt: skip
                log.warning("[%s] %s: %s", self.name, f, exc)
                self.coverage.gap("files", str(f), exc, gap_kind(exc))
                continue
            for pin in pins:
                key = _norm(pin.ecosystem, pin.name)
                if key not in cat.get(pin.ecosystem, {}):
                    continue
                k = (pin.ecosystem, key, pin.version)
                entry = found.setdefault(k, _Found(pin.ecosystem, key, pin.version))
                entry.files.add(pin.file)
                if pin.project:
                    entry.projects.add(pin.project)
        return [self._asset(f, cat[f.ecosystem][f.name]) for f in found.values()]

    def _asset(self, f: _Found, info: dict[str, Any]) -> CryptoAsset:
        pq_from = info.get("pq_from")
        status = "provides" if info.get("pq") else "none"
        if pq_from:
            status = "yes" if f.version and version_key(f.version) >= version_key(str(pq_from)) else "upgrade"
        extra = {
            "ecosystem": f.ecosystem,
            "package": f.name,
            "version": f.version,
            "does": info.get("does"),
            "algorithms": info.get("algorithms") or [],
            "public_key": bool(info.get("public_key")),
            "pairing": bool(info.get("pairing")),
            "pq": status,
            "pq_from": pq_from,
            "pq_note": info.get("pq_note"),
            "unmaintained": info.get("unmaintained"),
            "files": sorted(f.files),
            "projects": sorted(f.projects),
        }
        files = sorted(f.files)
        return self.asset(
            kind=KIND_LIBRARY,
            name=f"{f.name} {f.version or '(version not pinned)'}",
            native_id=f"{f.ecosystem}:{f.name}@{f.version or '?'}",
            algorithm=f.name,  # as crypto-libs does: a library is named, its algorithms are in extra
            state=STATE_ACTIVE,
            location=files[0] + (f" (+{len(files) - 1} more)" if len(files) > 1 else ""),
            used_by=[{"type": "application", "id": p, "via": "lockfile"} for p in sorted(f.projects)],
            extra={k: v for k, v in extra.items() if v is not None},
        )
