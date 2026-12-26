"""The agent: scan one network zone, sign the results, push them out to a keycensus server.

    agent:
      name: pci-east                         # as registered on the server
      server: https://keycensus.example.com:9743
      server_name: keycensus-prod            # the server's own name; part of what each result is signed for
      ca_file: /etc/keycensus/server-ca.pem  # optional; the system trust store otherwise
      private_key_file: /etc/keycensus/agent.pem   # or private_key_env, _vault, ... (keycensus keygen)
      interval: 1h
      spool: /var/lib/keycensus/spool
      spool_max: 24

The agent runs the same collectors as `keycensus scan`, up to the point before policy: the server grades
everything against one policy. It only connects out, and the server answers with a status code and
nothing else, so the server can never tell an agent what to scan (docs/AGENT-SERVER.md).

Each result is written to the spool (mode 0600) before it is sent, and removed once the server accepts
it. While the server is unreachable, results queue up to `spool_max`, oldest dropped first; they are
sent oldest first when it comes back. A result the server refuses (400, 403, 413) is moved to
`spool/refused/` for a person to look at, and never sent again.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .model import iso, utcnow
from .signing import ED25519, MLDSA65, SigningError, SigningKeys, load_private_key

log = logging.getLogger(__name__)

FORMAT = "keycensus-agent-result/1"
HEADERS = {ED25519: "KeyCensus-Signature-Ed25519", MLDSA65: "KeyCensus-Signature-ML-DSA-65"}
PATH = "/v1/results"


class AgentError(Exception):
    pass


def signing_input(body: bytes) -> bytes:
    """What an agent signs: the format and the SHA-256 of the uncompressed body.

    The format line keeps an agent's result signature from ever being taken for a signed scan manifest,
    should someone use the same key for both."""
    return f"{FORMAT}\n{hashlib.sha256(body).hexdigest()}\n".encode()


@dataclass
class AgentSettings:
    name: str
    server: str
    server_name: str
    keys: SigningKeys
    ca_file: str | None = None
    interval: float = 3600.0
    spool: Path = Path("spool")
    spool_max: int = 24
    timeout: float = 60.0

    @classmethod
    def from_config(cls, block: dict[str, Any] | None, base_dir: str | None = None) -> AgentSettings:
        from .cli import _seconds  # noqa: PLC0415 - the same duration syntax as --interval

        b = block or {}
        missing = [k for k in ("name", "server", "server_name") if not b.get(k)]
        if missing:
            raise AgentError(f"agent: {', '.join(missing)} {'is' if len(missing) == 1 else 'are'} required")
        server = str(b["server"]).rstrip("/")
        if not server.startswith("https://") and not b.get("allow_http"):
            raise AgentError("agent.server must be an https:// URL (allow_http: true only for a test lab)")
        try:
            keys = load_private_key({k: v for k, v in b.items() if k.startswith("private_key")})
        except (SigningError, Exception) as exc:  # noqa: BLE001 - a secrets backend error reads the same
            raise AgentError(f"agent: {exc}") from exc
        spool = Path(str(b.get("spool", "spool")))
        if not spool.is_absolute() and base_dir:
            spool = Path(base_dir) / spool
        spool_max = int(b.get("spool_max", 24))
        if spool_max < 1:
            raise AgentError("agent.spool_max must be at least 1")
        return cls(name=str(b["name"]), server=server, server_name=str(b["server_name"]), keys=keys,
                   ca_file=b.get("ca_file"), interval=_seconds(str(b.get("interval", "1h"))), spool=spool,
                   spool_max=spool_max, timeout=float(b.get("timeout", 60)))  # fmt: skip


def build(settings: AgentSettings, results: list, seq: int, config_sha256: str | None) -> tuple[bytes, dict[str, str]]:
    """(gzip-compressed body, {header: base64 signature}) for one run of the agent's sources."""
    doc = {
        "format": FORMAT,
        "server": settings.server_name,
        "agent": settings.name,
        "seq": seq,
        "sent_at": iso(utcnow()),
        "keycensus": __version__,
        "config_sha256": config_sha256,
        "sources": [r.to_dict() for r in results],
    }
    body = json.dumps(doc, sort_keys=True, default=str).encode()
    msg = signing_input(body)
    sigs = {HEADERS[alg]: base64.b64encode(k.sign(msg)).decode() for alg, k in settings.keys.keys.items()}
    return gzip.compress(body, mtime=0), sigs


class Spool:
    """Results waiting to be sent: SEQ.json.gz and SEQ.sig.json, oldest first."""

    def __init__(self, root: Path, limit: int):
        self.root, self.limit = root, limit
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.root / "refused").mkdir(exist_ok=True, mode=0o700)

    def next_seq(self) -> int:
        """Higher than any result this agent sent before. Milliseconds since 1970, or one more than the last
        one, so a lost spool or a reinstalled agent still sends a sequence number the server takes."""
        last_file = self.root / "last_seq"
        last = int(last_file.read_text(encoding="utf-8")) if last_file.exists() else 0
        seq = max(last + 1, int(time.time() * 1000))
        _write(last_file, str(seq).encode())
        return seq

    def add(self, seq: int, body: bytes, sigs: dict[str, str]) -> None:
        _write(self.root / f"{seq:020d}.sig.json", json.dumps(sigs).encode())
        _write(self.root / f"{seq:020d}.json.gz", body)  # last: a body without its signature is never sent
        waiting = self.waiting()
        for old in waiting[: max(0, len(waiting) - self.limit)]:
            log.warning("agent spool is full (%d): dropping result %d, never sent", self.limit, old)
            self._remove(old)

    def waiting(self) -> list[int]:
        return sorted(int(p.name.split(".")[0]) for p in self.root.glob("*.json.gz"))

    def load(self, seq: int) -> tuple[bytes, dict[str, str]]:
        return (self.root / f"{seq:020d}.json.gz").read_bytes(), json.loads(
            (self.root / f"{seq:020d}.sig.json").read_text(encoding="utf-8")
        )

    def refuse(self, seq: int) -> None:
        for suffix in ("json.gz", "sig.json"):
            src = self.root / f"{seq:020d}.{suffix}"
            if src.exists():
                src.rename(self.root / "refused" / src.name)

    def _remove(self, seq: int) -> None:
        for suffix in ("json.gz", "sig.json"):
            (self.root / f"{seq:020d}.{suffix}").unlink(missing_ok=True)

    done = _remove


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    tmp.replace(path)


def send(settings: AgentSettings, body: bytes, sigs: dict[str, str]) -> tuple[int, str]:
    """POST one result. (status, reason); status 0 when the server could not be reached."""
    req = urllib.request.Request(settings.server + PATH, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Content-Encoding": "gzip",
                                          "KeyCensus-Agent": settings.name, **sigs})  # fmt: skip
    ctx = ssl.create_default_context(cafile=settings.ca_file) if settings.server.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=settings.timeout, context=ctx) as resp:  # noqa: S310 - https, checked
            return resp.status, ""
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(512).decode(errors="replace").strip()
    except (urllib.error.URLError, OSError) as exc:
        return 0, str(getattr(exc, "reason", exc))


def drain(settings: AgentSettings, spool: Spool) -> dict[str, int]:
    """Send everything in the spool, oldest first. Stops at the first result the server cannot take now."""
    counts = {"sent": 0, "duplicate": 0, "refused": 0, "waiting": 0}
    for seq in spool.waiting():
        body, sigs = spool.load(seq)
        status, reason = send(settings, body, sigs)
        if status == 202:
            spool.done(seq)
            counts["sent"] += 1
        elif status == 409:  # the server already has this one, or a newer one
            log.warning("server already has result %d or a newer one (%s); dropping it", seq, reason)
            spool.done(seq)
            counts["duplicate"] += 1
        elif status in (400, 403, 413):
            log.error("server refused result %d: %d %s. Moved to %s/refused; it will not be sent again",
                      seq, status, reason, spool.root)  # fmt: skip
            spool.refuse(seq)
            counts["refused"] += 1
        else:
            log.warning("server unreachable or busy (%s %s); %d result(s) wait in the spool",
                        status or "no answer", reason, len(spool.waiting()))  # fmt: skip
            break
    counts["waiting"] = len(spool.waiting())
    return counts


def run_once(config, settings: AgentSettings, policy=None) -> dict[str, int]:
    """Scan, spool the signed result, send everything waiting."""
    from .scanner import collect  # noqa: PLC0415

    spool = Spool(settings.spool, settings.spool_max)
    results = collect(config, policy)
    for r in results:
        for a in r.assets:
            a.extra = {**a.extra, "agent": settings.name}
    seq = spool.next_seq()
    body, sigs = build(settings, results, seq, config.config_sha256)
    spool.add(seq, body, sigs)
    log.info("agent %s: result %d, %d source(s), %d asset(s)", settings.name, seq, len(results),
             sum(len(r.assets) for r in results))  # fmt: skip
    return drain(settings, spool)


def run(config, settings: AgentSettings, policy=None) -> None:
    while True:
        started = time.monotonic()
        try:
            counts = run_once(config, settings, policy)
            log.info("agent %s: %s", settings.name, ", ".join(f"{k} {v}" for k, v in counts.items()))
        except Exception as exc:  # noqa: BLE001 - keep running; the next interval tries again
            log.exception("agent run failed: %s", exc)
        time.sleep(max(1.0, settings.interval - (time.monotonic() - started)))
