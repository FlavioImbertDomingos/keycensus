"""Crypto libraries in binaries and container images: which TLS stack a program carries, and whether that
version can do post-quantum hybrid key exchange (X25519MLKEM768).

    - name: app-servers
      type: crypto-libs
      paths: [/usr/lib, /opt/payments/bin]      # files or directories: executables and shared libraries
      image_archives: [/tmp/api.tar]            # `docker image save` output or an OCI image layout tarball
      images: [ghcr.io/acme/api:1.4]            # saved with the local docker CLI first (needs docker)
      containers: true                          # say which containers use each image (docker ps -a on this host)
      max_file_mb: 256                          # larger files are skipped and counted

A TLS endpoint scan shows what a server negotiates today; this shows what the software could negotiate after
an upgrade or a configuration change, including clients and programs that never listen on a port. Each library
found is an asset of kind `library`, with its version and the file it was found in.

How versions are read, from strings the libraries carry themselves (no code is run):

| Library | Evidence |
|---|---|
| OpenSSL | `OpenSSL 3.0.13 30 Jan 2024` (also inside Node.js, Python and other programs that link it statically) |
| LibreSSL | `LibreSSL 4.3.2` |
| BoringSSL | the name only: BoringSSL has no version numbers |
| GnuTLS | `GnuTLS 3.8.3` in its logging banner |
| NSS | the bare version (`3.98`) inside libnss3 |
| wolfSSL | `wolfSSL 5.8.0`, when the build keeps the string; otherwise the name only |
| Mbed TLS | `Mbed TLS 3.5.2` / `mbed TLS 2.28.8` |
| Go crypto/tls | the Go version in the build info of a Go program that links crypto/tls |

Post-quantum hybrid support by version (the release that first shipped it):

| Library | `default` (offered unless configured off) | `supported` (can be enabled) | `build-dependent` |
|---|---|---|---|
| OpenSSL | 3.5.0 | | |
| Go crypto/tls | 1.24 | | |
| NSS | 3.118 | 3.105 | |
| LibreSSL | | 4.3.1 | |
| GnuTLS | | | 3.8.8 (experimental; with liboqs or leancrypto) |
| wolfSSL | | | 5.8.0 (built with ML-KEM) |
| Mbed TLS | | | none yet |

BoringSSL has implemented X25519MLKEM768 since 2024, but without a version number keycensus cannot tell an
older build, so it says `unknown`.
"""

from __future__ import annotations

import gzip
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..analysis.image_advice import ENV_NAMES
from ..model import GAP_DENIED, GAP_ERROR, GAP_UNAVAILABLE, KIND_LIBRARY, CryptoAsset
from .base import Collector

log = logging.getLogger(__name__)

PQ_DEFAULT, PQ_SUPPORTED, PQ_BUILD, PQ_NO, PQ_UNKNOWN = "default", "supported", "build-dependent", "no", "unknown"

# OpenSSL end of upstream support (openssl-library.org release strategy). A distribution may still patch an old
# version number (Ubuntu, RHEL and Debian backport fixes), which the finding says.
OPENSSL_EOL = {"0.9": "2015-12-31", "1.0": "2019-12-31", "1.1": "2023-09-11", "3.0": "2026-09-07",
               "3.1": "2025-03-14", "3.2": "2025-11-23", "3.3": "2026-04-09", "3.4": "2026-10-22",
               "3.5": "2030-04-08", "3.6": "2026-11-01", "4.0": "2027-05-14"}  # fmt: skip

# The names this source gives the libraries it recognises
TLS_LIBRARIES = {"OpenSSL", "LibreSSL", "BoringSSL", "GnuTLS", "NSS", "wolfSSL", "Mbed TLS", "Go crypto/tls"}

_MAGIC = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"MZ",
          b"\xca\xfe\xba\xbe")  # fmt: skip
_OPENSSL = re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:[-+][\w.~-]+)? +\d{1,2} [A-Z][a-z]{2} \d{4}")
_LIBRESSL = re.compile(rb"LibreSSL (\d+\.\d+\.\d+)")
_GNUTLS = re.compile(rb"GnuTLS (\d+\.\d+\.\d+)")
_MBEDTLS = re.compile(rb"[Mm]bed ?TLS (\d+\.\d+\.\d+)")
_WOLFSSL = re.compile(rb"wolfSSL[ _]v?(\d+\.\d+\.\d+)")
_NSS_VERSION = re.compile(rb"\x00(3\.\d{2,3}(?:\.\d+)?)\x00")
_GO = re.compile(rb"Go buildinf:[\s\S]{0,48}?go(1\.\d+(?:\.\d+)?)")
_OPENSSL_IMPL = b"OPENSSLDIR: "
CHUNK = 8 << 20
OVERLAP = 256


def _v(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])


def pq_support(library: str, version: str | None) -> tuple[str, str]:
    """(support, why) for post-quantum hybrid key exchange in TLS 1.3."""
    if library == "BoringSSL":
        return PQ_UNKNOWN, "BoringSSL has X25519MLKEM768 since 2024, but carries no version to tell an older build"
    if not version:
        return PQ_UNKNOWN, f"{library} was found but its version could not be read"
    v = _v(version)
    table: dict[str, list[tuple[tuple[int, ...], str, str]]] = {
        "OpenSSL": [((3, 5), PQ_DEFAULT, "OpenSSL 3.5 and later offer X25519MLKEM768 by default")],
        "Go crypto/tls": [((1, 24), PQ_DEFAULT, "Go 1.24 and later offer X25519MLKEM768 by default")],
        "NSS": [((3, 118), PQ_DEFAULT, "NSS 3.118 and later offer mlkem768x25519 by default"),
                ((3, 105), PQ_SUPPORTED, "NSS 3.105 to 3.117 support mlkem768x25519 when it is enabled")],
        "LibreSSL": [((4, 3, 1), PQ_SUPPORTED, "LibreSSL 4.3.1 and later support the MLKEM768_X25519 key share")],
        "GnuTLS": [((3, 8, 8), PQ_BUILD, "GnuTLS 3.8.8 and later have experimental X25519MLKEM768, if the build "
                                         "includes an ML-KEM backend")],
        "wolfSSL": [((5, 8, 0), PQ_BUILD, "wolfSSL 5.8.0 and later have X25519MLKEM768 when built with ML-KEM")],
        "Mbed TLS": [],
    }  # fmt: skip
    for since, support, why in table.get(library, []):
        if v >= since:
            return support, why
    if library == "Go crypto/tls" and v >= (1, 23):
        return PQ_NO, "Go 1.23 offers only the draft X25519Kyber768Draft00, which current servers no longer accept"
    if library == "Mbed TLS":
        return PQ_NO, "Mbed TLS has no ML-KEM key exchange in TLS"
    return PQ_NO, f"{library} {version} predates post-quantum hybrid key exchange"


def end_of_support(library: str, version: str | None) -> str | None:
    if library != "OpenSSL" or not version:
        return None
    major = ".".join(version.split(".")[:2])
    return OPENSSL_EOL.get(major)


def scan_bytes(data: bytes, name: str = "") -> list[tuple[str, str | None]]:
    """Every (library, version) whose own strings are in `data`. `name` is the file name, for NSS."""
    found: list[tuple[str, str | None]] = []
    seen: set[tuple[str, str | None]] = set()

    def add(lib: str, ver: str | None) -> None:
        if (lib, ver) not in seen:
            seen.add((lib, ver))
            found.append((lib, ver))

    for m in _OPENSSL.finditer(data):
        add("OpenSSL", m[1].decode())
    for m in _LIBRESSL.finditer(data):
        add("LibreSSL", m[1].decode())
    if b"\x00BoringSSL\x00" in data:  # OpenSSL_version() in BoringSSL returns just the name
        add("BoringSSL", None)
    for m in _GNUTLS.finditer(data):
        add("GnuTLS", m[1].decode())
    for m in _MBEDTLS.finditer(data):
        add("Mbed TLS", m[1].decode())
    wolf = [m[1].decode() for m in _WOLFSSL.finditer(data)]
    for v in wolf:
        add("wolfSSL", v)
    if not wolf and (name.startswith("libwolfssl") or b"wolfSSL_CTX_new" in data):
        add("wolfSSL", None)
    if name.startswith(("libnss3.", "libnss3-")) or name == "nss3.dll":
        m = _NSS_VERSION.search(data)
        add("NSS", m[1].decode() if m else None)
    m = _GO.search(data)  # a Go program; scan_stream keeps it only if it links crypto/tls
    if m:
        add("Go crypto/tls", m[1].decode())
    # OpenSSL's own string also names the OpenSSL that LibreSSL and BoringSSL imitate: drop the echo
    if any(lib in ("LibreSSL", "BoringSSL") for lib, _ in found):
        found = [x for x in found if x[0] != "OpenSSL"]
    return found


def _looks_binary(head: bytes, name: str) -> bool:
    if head.startswith(_MAGIC):
        return True
    return bool(re.search(r"\.(so(\.\d+)*|dylib|dll|exe)$", name))


def scan_stream(f: io.BufferedIOBase | Any, name: str) -> list[tuple[str, str | None]]:
    """Scan a file object in chunks, so a 500 MB binary is not read into memory at once."""
    head = f.read(8)
    if not _looks_binary(head, name):
        return []
    found: list[tuple[str, str | None]] = []
    has_impl = has_tls = False
    tail = head
    while True:
        chunk = f.read(CHUNK)
        data = tail + chunk
        has_impl = has_impl or _OPENSSL_IMPL in data
        has_tls = has_tls or b"crypto/tls" in data
        for hit in scan_bytes(data, name):
            if hit not in found:
                found.append(hit)
        if not chunk:
            break
        tail = data[-OVERLAP:]
    # A program that only links OpenSSL dynamically can still hold the version text of the headers it was
    # compiled against. The library itself (libcrypto, or a program that embeds it, like Node.js) also holds
    # OpenSSL_version(OPENSSL_DIR)'s "OPENSSLDIR: " string: without it, the hit is the headers, not the library.
    if not has_impl:
        found = [x for x in found if x[0] not in ("OpenSSL", "LibreSSL")]
    if not has_tls:
        found = [x for x in found if x[0] != "Go crypto/tls"]
    # a versionless hit (wolfSSL, NSS) is redundant once a chunk gave the version
    versioned = {lib for lib, v in found if v}
    return [(lib, v) for lib, v in found if v or lib not in versioned]


class CryptoLibsCollector(Collector):
    type_name = "crypto-libs"

    def collect(self) -> list[CryptoAsset]:
        self.max_bytes = int(float(self.opt.get("max_file_mb", 256)) * (1 << 20))
        self.skipped_large = 0
        out: list[CryptoAsset] = []
        paths = self.present([str(p) for p in self.opt.get("paths") or []])
        archives = [str(p) for p in self.opt.get("image_archives") or []]
        images = [str(p) for p in self.opt.get("images") or []]
        if not (paths or archives or images):
            raise ValueError(f"[{self.name}] crypto-libs needs paths, image_archives or images")
        self.coverage.expect("paths", len(paths))
        for p in paths:
            out += self._scan_path(Path(p))
        self.coverage.expect("images", len(archives) + len(images))
        for a in archives:
            out += self._scan_archive(Path(a), image=Path(a).name)
        users = self._containers(images) if images and self.opt.get("containers") else None
        for ref in images:
            found = self._scan_image(ref)
            if users is not None:
                for a in found:
                    names, compose = users[ref]
                    a.extra.update(image_in_use=bool(names), containers=names, compose=compose)
            out += found
        if self.skipped_large:
            log.info("[%s] %d file(s) over max_file_mb were skipped", self.name, self.skipped_large)
        return out

    # ---- files on disk
    def _scan_path(self, root: Path) -> list[CryptoAsset]:
        if not root.exists():
            self.coverage.gap("paths", str(root), "does not exist", GAP_UNAVAILABLE)
            return []
        out: list[CryptoAsset] = []
        # a file named in paths: is followed if it is a link; inside a folder, links are skipped (the target is
        # usually in the same folder, and would be counted twice)
        files = [root.resolve()] if root.is_file() else self._walk(root)
        for path in files:
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                if path.stat().st_size > self.max_bytes:
                    self.skipped_large += 1
                    continue
                with path.open("rb") as f:
                    hits = scan_stream(f, path.name)
            except OSError as exc:
                self.coverage.gap("files", str(path), str(exc), GAP_DENIED)
                continue
            out += [self._asset(lib, ver, str(path)) for lib, ver in hits]
        self.coverage.ok("paths")
        return out

    def _walk(self, root: Path) -> Iterator[Path]:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", "proc", "sys")]
            for fn in filenames:
                yield Path(dirpath) / fn

    # ---- container images
    def _scan_image(self, ref: str) -> list[CryptoAsset]:
        docker = shutil.which("docker")
        if not docker:
            self.coverage.gap("images", ref, "the docker CLI is not installed; use image_archives", GAP_UNAVAILABLE)
            return []
        with tempfile.TemporaryDirectory() as tmp:
            tar = Path(tmp) / "image.tar"
            try:
                subprocess.run([docker, "image", "save", "-o", str(tar), ref], check=True, capture_output=True,
                               timeout=float(self.opt.get("save_timeout", 600)))  # fmt: skip
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                why = (getattr(exc, "stderr", b"") or b"").decode(errors="replace").strip() or str(exc)
                self.coverage.gap("images", ref, f"docker image save failed: {why[:200]}", GAP_ERROR)
                return []
            return self._scan_archive(tar, image=ref)

    def _containers(self, images: list[str]) -> dict[str, tuple[list[str], list[dict]]] | None:
        """For each image, the containers on this host made from it (stopped ones marked) and the Compose services
        they belong to; None when docker cannot say."""
        docker = shutil.which("docker")
        if not docker:
            return None

        def run(*args: str) -> str:
            return subprocess.run([docker, *args], check=True, capture_output=True, text=True, timeout=60).stdout

        label = '{{index .Config.Labels "com.docker.compose.%s"}}'
        fields = ["{{.Image}}", "{{.Config.Image}}", "{{.Name}}", "{{.State.Running}}", label % "service",
                  label % "project.working_dir", label % "project.config_files"]  # fmt: skip
        try:
            ids = run("ps", "-aq", "--no-trunc").split()
            text = run("inspect", "--type", "container", "--format", "\t".join(fields), *ids) if ids else ""
            image_ids = {ref: run("image", "inspect", "--format", "{{.Id}}", ref).strip() for ref in images}
        except (OSError, subprocess.SubprocessError) as exc:
            log.info("[%s] which containers use each image is not known: %s", self.name, exc)
            return None
        out: dict[str, tuple[list[str], list[dict]]] = {ref: ([], []) for ref in images}
        for row in (line.split("\t") for line in text.splitlines()):
            if len(row) != len(fields):
                continue
            image_id, name, container, running, service, folder, files = ("" if v == "<no value>" else v for v in row)
            # by ID, and by name too: Docker's containerd store gives the container another ID than the image
            by_id = [ref for ref, i in image_ids.items() if i == image_id]
            tagged = name if "@" in name or ":" in name.rpartition("/")[2] else f"{name}:latest"
            for ref in by_id or [ref for ref in images if ref == tagged]:
                out[ref][0].append(container.lstrip("/") + ("" if running == "true" else " (stopped)"))
                if service and folder:
                    entry = {"service": service, "folder": folder, "files": _compose_files(folder, files)}
                    if entry not in out[ref][1]:
                        out[ref][1].append(entry)
        return out

    def _scan_archive(self, path: Path, image: str) -> list[CryptoAsset]:
        try:
            outer = tarfile.open(path)
        except (OSError, tarfile.TarError) as exc:
            self.coverage.gap("images", image, f"not a readable image archive: {exc}", GAP_ERROR)
            return []
        with outer:
            try:
                layers = _layers(outer)
                env = _image_env(outer)
            except (KeyError, ValueError) as exc:
                self.coverage.gap("images", image, f"no manifest.json or index.json: {exc}", GAP_ERROR)
                return []
            files: dict[str, list[tuple[str, str | None]]] = {}
            for name in layers:
                member = outer.extractfile(name)
                if member is None:
                    continue
                raw = member.read()
                if raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                with tarfile.open(fileobj=io.BytesIO(raw)) as layer:
                    for m in layer:
                        base = os.path.basename(m.name)
                        parent = os.path.dirname(m.name)
                        if base.startswith(".wh."):  # whiteout: the file was deleted in this layer
                            gone = os.path.join(parent, base[4:]).lstrip("./")
                            files = {k: v for k, v in files.items() if k != gone and not k.startswith(gone + "/")}
                            continue
                        if not m.isfile():
                            continue
                        key = m.name.lstrip("./")
                        if m.size > self.max_bytes:
                            self.skipped_large += 1
                            continue
                        f = layer.extractfile(m)
                        hits = scan_stream(f, base) if f else []
                        if hits:
                            files[key] = hits
                        else:
                            files.pop(key, None)
        self.coverage.ok("images")
        found = [self._asset(lib, ver, f"/{p}", image=image) for p, hits in sorted(files.items()) for lib, ver in hits]
        for asset in found:
            asset.extra["image_env"] = env
        return found

    def _asset(self, library: str, version: str | None, where: str, image: str | None = None) -> CryptoAsset:
        support, why = pq_support(library, version)
        eol = end_of_support(library, version)
        name = f"{library} {version or '(version unknown)'}"
        location = f"{image}:{where}" if image else where
        return self.asset(
            kind=KIND_LIBRARY,
            name=name,
            native_id=f"{library}|{version}|{location}",
            algorithm=library,
            location=location,
            extra={"library": library, "version": version, "file": where, "image": image,
                   "pq_hybrid": support, "pq_hybrid_why": why, "end_of_support": eol},
        )  # fmt: skip


def _compose_files(folder: str, files: str) -> list[str]:
    """The -f options a Compose project needs: none when it is the one file Compose finds by itself."""
    paths = [f for f in files.split(",") if f]
    default = {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
    if len(paths) == 1 and os.path.dirname(paths[0]) == folder and os.path.basename(paths[0]) in default:
        return []
    return paths


def _image_env(outer: tarfile.TarFile) -> dict[str, str]:
    """The version variables of the official base images (NGINX_VERSION ...) from the image's config. Only those:
    an image's other variables can hold secrets."""
    try:
        manifest = json.load(outer.extractfile("manifest.json"))  # type: ignore[arg-type]
        config = json.load(outer.extractfile(manifest[0]["Config"]))  # type: ignore[arg-type]
        env = dict(v.split("=", 1) for v in (config.get("config") or {}).get("Env") or [] if "=" in v)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return {}
    return {k: env[k] for k in ENV_NAMES if env.get(k)}


def _layers(outer: tarfile.TarFile) -> list[str]:
    """Layer member names, bottom first, from a `docker image save` (manifest.json) or OCI layout (index.json)."""
    names = set(outer.getnames())
    if "manifest.json" in names:
        manifest = json.load(outer.extractfile("manifest.json"))  # type: ignore[arg-type]
        return list(manifest[0]["Layers"])
    index = json.load(outer.extractfile("index.json"))  # type: ignore[arg-type]
    digest = index["manifests"][0]["digest"]

    def blob(d: str) -> str:
        algo, hexd = d.split(":", 1)
        return f"blobs/{algo}/{hexd}"

    doc = json.load(outer.extractfile(blob(digest)))  # type: ignore[arg-type]
    if "manifests" in doc:  # an image index: take the first platform
        doc = json.load(outer.extractfile(blob(doc["manifests"][0]["digest"])))  # type: ignore[arg-type]
    return [blob(layer["digest"]) for layer in doc["layers"]]
