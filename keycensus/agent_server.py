"""The central server's side of agents: registration, the checks on each pushed result, and the store.

    server:
      name: keycensus-prod          # every result must be signed for this name
      listen: 0.0.0.0
      port: 9743                    # the push endpoint; the report and CBOM stay on serve.port
      tls: {cert_file: /etc/keycensus/tls.crt, key_file: /etc/keycensus/tls.key}
      state: /var/lib/keycensus/server.db
      stale_after: 3h               # an agent silent this long is shown as not reporting
      max_result_mb: 64
      clock_skew: 15m

Rules (docs/AGENT-SERVER.md): agents connect out; the server answers each push with a status code and
nothing else; every result is signed by the agent's registered key(s), for this server's name, with a
sequence number higher than the last; an agent reports only the sources registered to it; and an agent
that is silent or revoked never makes a key disappear or a finding close: its sources are shown as not
reporting and their assets are carried with `observed: false`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
import sqlite3
import threading
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .agent import FORMAT, HEADERS, PATH, signing_input
from .model import SourceResult, iso, utcnow
from .signing import LABELS, SigningError, SigningKeys, _blocks, _collect

log = logging.getLogger(__name__)

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


class ServerError(Exception):
    pass


class Refused(Exception):
    """A pushed result the server will not take: HTTP status and a one-line reason."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


@dataclass
class ServerSettings:
    name: str
    state: Path
    listen: str = "127.0.0.1"
    port: int = 9743
    tls_cert: str | None = None
    tls_key: str | None = None
    stale_after: float = 3 * 3600.0
    max_result_bytes: int = 64 * 1024 * 1024
    clock_skew: float = 15 * 60.0
    rebuild_after: float = 60.0  # at most one rebuild a minute, however many agents push

    @classmethod
    def from_config(cls, block: dict[str, Any] | None, base_dir: str | None = None) -> ServerSettings:
        from .cli import _seconds  # noqa: PLC0415

        b = block or {}
        if not b.get("name"):
            raise ServerError("server.name is required: every agent result is signed for it")
        state = Path(str(b.get("state", "keycensus-server.db")))
        if not state.is_absolute() and base_dir:
            state = Path(base_dir) / state
        tls = b.get("tls") or {}
        if bool(tls.get("cert_file")) != bool(tls.get("key_file")):
            raise ServerError("server.tls needs both cert_file and key_file")
        listen = str(b.get("listen", "127.0.0.1"))
        if not tls and listen not in ("127.0.0.1", "::1", "localhost") and not b.get("allow_http"):
            raise ServerError("server: set tls (cert_file, key_file) to listen beyond loopback "
                              "(allow_http: true only for a test lab)")  # fmt: skip
        return cls(name=str(b["name"]), state=state, listen=listen, port=int(b.get("port", 9743)),
                   tls_cert=tls.get("cert_file"), tls_key=tls.get("key_file"),
                   stale_after=_seconds(str(b.get("stale_after", "3h"))),
                   max_result_bytes=int(float(b.get("max_result_mb", 64)) * 1024 * 1024),
                   clock_skew=_seconds(str(b.get("clock_skew", "15m"))),
                   rebuild_after=_seconds(str(b.get("rebuild_after", "60s"))))  # fmt: skip


def load_public_keys(pem: bytes, what: str) -> SigningKeys:
    try:
        objs = [serialization.load_pem_public_key(b) for b in _blocks(pem)]
    except ValueError as exc:
        raise ServerError(f"{what}: not a PEM public key ({exc})") from exc
    try:
        return _collect(objs, what)
    except SigningError as exc:
        raise ServerError(str(exc)) from exc


class Store:
    """One SQLite file: agents, which sources each may report, and each source's latest result."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS agents (
      name TEXT PRIMARY KEY, zone TEXT, public_keys TEXT NOT NULL, fingerprints TEXT NOT NULL,
      status TEXT NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, last_report TEXT,
      added_at TEXT NOT NULL, added_by TEXT, revoked_at TEXT, revoke_reason TEXT);
    CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, agent TEXT NOT NULL REFERENCES agents(name));
    CREATE TABLE IF NOT EXISTS results (
      source TEXT PRIMARY KEY, agent TEXT NOT NULL, seq INTEGER NOT NULL, sent_at TEXT NOT NULL,
      result TEXT NOT NULL, bundle_sha256 TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS bundles (
      agent TEXT PRIMARY KEY, seq INTEGER NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL, signatures TEXT NOT NULL);
    """

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        new = not path.exists()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if new:
            path.chmod(0o600)
        self.lock = threading.Lock()
        self.db.executescript(self.SCHEMA)
        self.db.execute("PRAGMA journal_mode=WAL")

    def _one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    # ---- registration --------------------------------------------------
    def add(self, name: str, pub_pem: bytes, zone: str | None, sources: list[str], by: str | None) -> SigningKeys:
        if not _NAME.match(name):
            raise ServerError(f"agent name {name!r}: letters, digits, '.', '_' and '-' only")
        keys = load_public_keys(pub_pem, f"agent {name}'s public key")
        bad = [s for s in sources if not _NAME.match(s)]
        if bad or not sources:
            raise ServerError(f"agent {name}: give at least one source name; not valid: {', '.join(bad)}")
        with self.lock:
            if self._one("SELECT 1 FROM agents WHERE name=?", name):
                raise ServerError(f"agent {name} is already registered (use rekey for a new key)")
            for s in sources:
                row = self._one("SELECT agent FROM sources WHERE name=?", s)
                if row:
                    raise ServerError(f"source {s} belongs to agent {row[0]}")
            self.db.execute("BEGIN")
            self.db.execute(
                "INSERT INTO agents(name, zone, public_keys, fingerprints, status, added_at, added_by) "
                "VALUES (?,?,?,?, 'active', ?, ?)",
                (name, zone, pub_pem.decode(), json.dumps(keys.fingerprints()), iso(utcnow()), by),
            )
            self.db.executemany("INSERT INTO sources(name, agent) VALUES (?,?)", [(s, name) for s in sources])
            self.db.execute("COMMIT")
        return keys

    def rekey(self, name: str, pub_pem: bytes) -> tuple[dict, dict]:
        keys = load_public_keys(pub_pem, f"agent {name}'s public key")
        with self.lock:
            row = self._one("SELECT fingerprints, status FROM agents WHERE name=?", name)
            if not row:
                raise ServerError(f"no agent {name}")
            self.db.execute("UPDATE agents SET public_keys=?, fingerprints=?, status='active', revoked_at=NULL, "
                            "revoke_reason=NULL WHERE name=?",
                            (pub_pem.decode(), json.dumps(keys.fingerprints()), name))  # fmt: skip
        return json.loads(row[0]), keys.fingerprints()

    def revoke(self, name: str, reason: str) -> None:
        with self.lock:
            cur = self.db.execute("UPDATE agents SET status='revoked', revoked_at=?, revoke_reason=? WHERE name=?",
                                  (iso(utcnow()), reason, name))  # fmt: skip
        if not cur.rowcount:
            raise ServerError(f"no agent {name}")

    def remove_source(self, source: str) -> str:
        with self.lock:
            row = self._one("SELECT agent FROM sources WHERE name=?", source)
            if not row:
                raise ServerError(f"no source {source}")
            self.db.execute("BEGIN")
            self.db.execute("DELETE FROM sources WHERE name=?", (source,))
            self.db.execute("DELETE FROM results WHERE source=?", (source,))
            self.db.execute("COMMIT")
        return row[0]

    def agents(self) -> list[dict]:
        cols = ("name", "zone", "fingerprints", "status", "last_seq", "last_report", "added_at", "added_by",
                "revoked_at", "revoke_reason")  # fmt: skip
        out = []
        for row in self.db.execute(f"SELECT {', '.join(cols)} FROM agents ORDER BY name"):  # noqa: S608 - fixed names
            d = dict(zip(cols, row, strict=True))
            d["fingerprints"] = json.loads(d["fingerprints"])
            d["sources"] = [r[0] for r in self.db.execute("SELECT name FROM sources WHERE agent=? ORDER BY name",
                                                          (d["name"],))]  # fmt: skip
            out.append(d)
        return out

    def agent(self, name: str) -> dict | None:
        row = self._one("SELECT public_keys, status, last_seq FROM agents WHERE name=?", name)
        if not row:
            return None
        allowed = {r[0] for r in self.db.execute("SELECT name FROM sources WHERE agent=?", (name,))}
        return {"keys": load_public_keys(row[0].encode(), name), "status": row[1], "last_seq": row[2],
                "sources": allowed}  # fmt: skip

    # ---- results ---------------------------------------------------------
    def accept(self, agent: str, seq: int, sent_at: str, sources: list[dict], sha: str, body: bytes,
               sigs: dict[str, str]) -> bool:  # fmt: skip
        """Store a checked result. False when a newer one won the race (the caller answers 409)."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            cur = self.db.execute("UPDATE agents SET last_seq=?, last_report=? WHERE name=? AND last_seq<? "
                                  "AND status='active'", (seq, sent_at, agent, seq))  # fmt: skip
            if not cur.rowcount:
                self.db.execute("ROLLBACK")
                return False
            for s in sources:
                self.db.execute(
                    "INSERT OR REPLACE INTO results(source, agent, seq, sent_at, result, bundle_sha256) "
                    "VALUES (?,?,?,?,?,?)",
                    (s["name"], agent, seq, sent_at, json.dumps(s), sha),
                )
            self.db.execute("INSERT OR REPLACE INTO bundles(agent, seq, sha256, body, signatures) VALUES (?,?,?,?,?)",
                            (agent, seq, sha, zlib.compress(body), json.dumps(sigs)))  # fmt: skip
            self.db.execute("COMMIT")
        return True

    def results(self, stale_after: float, now: datetime | None = None) -> list[SourceResult]:
        """Every registered source's latest result. A silent, revoked or never-reporting agent's sources are
        failed sources whose assets are carried with observed: false."""
        now = now or utcnow()
        agents = {r[0]: {"zone": r[1], "status": r[2], "last_report": r[3]}
                  for r in self.db.execute("SELECT name, zone, status, last_report FROM agents")}  # fmt: skip
        stored = {r[0]: (r[1], json.loads(r[2]))
                  for r in self.db.execute("SELECT source, agent, result FROM results")}  # fmt: skip
        out = []
        for source, agent in self.db.execute("SELECT name, agent FROM sources ORDER BY name").fetchall():
            info = agents[agent]
            why = None
            if info["status"] != "active":
                why = f"agent {agent} is revoked"
            elif not info["last_report"]:
                why = f"agent {agent} has not reported yet"
            else:
                last = datetime.fromisoformat(info["last_report"].replace("Z", "+00:00"))
                if (now - last).total_seconds() > stale_after:
                    why = f"agent {agent} has not reported since {last:%Y-%m-%d %H:%M} UTC"
            if source in stored and stored[source][0] == agent:
                r = SourceResult.from_dict(stored[source][1])
            else:
                r = SourceResult(name=source, type="agent")
            for a in r.assets:
                a.extra = {**a.extra, "agent": agent, **({"zone": info["zone"]} if info["zone"] else {})}
            if why:
                r.error = why
                for a in r.assets:
                    a.observed = False
                    a.extra = {**a.extra, "not_observed_because": why}
                r.carried = len(r.assets)
            out.append(r)
        return out

    def last_reports(self) -> dict[str, str | None]:
        return {r[0]: r[1] for r in self.db.execute("SELECT name, last_report FROM agents")}


def check(store: Store, settings: ServerSettings, raw: bytes, headers, now: datetime | None = None) -> dict:
    """Every check on one pushed result, in order. Returns the parsed result; raises Refused."""
    now = now or utcnow()
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)  # gzip
        body = d.decompress(raw, settings.max_result_bytes * 8)
        if d.unconsumed_tail:
            raise Refused(413, "the result decompresses past the size limit")
    except zlib.error as exc:
        raise Refused(400, f"the body is not gzip ({exc})") from exc
    name = headers.get("KeyCensus-Agent") or ""
    agent = store.agent(name) if _NAME.match(name) else None
    if agent is None:
        raise Refused(403, "unknown agent")
    msg = signing_input(body)
    for alg, key in agent["keys"].keys.items():
        sig = headers.get(HEADERS[alg])
        if not sig:
            raise Refused(403, f"the {LABELS[alg]} signature is missing")
        try:
            key.verify(base64.b64decode(sig, validate=True), msg)
        except (InvalidSignature, binascii.Error, ValueError) as exc:
            raise Refused(403, f"the {LABELS[alg]} signature does not verify") from exc
    if agent["status"] != "active":  # after the signature: only the agent itself learns it was revoked
        raise Refused(403, f"agent {name} is revoked")
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise Refused(400, "the body is not JSON") from exc
    if not isinstance(doc, dict):
        raise Refused(400, "the body is not a JSON object")
    if doc.get("format") != FORMAT:
        raise Refused(400, f"format is not {FORMAT}")
    if doc.get("agent") != name:
        raise Refused(403, "the result names another agent")
    if doc.get("server") != settings.name:
        raise Refused(403, "the result was signed for another server")
    seq = doc.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq <= agent["last_seq"]:
        raise Refused(409, "seq is not higher than the last result accepted from this agent")
    try:
        sent = datetime.fromisoformat(str(doc.get("sent_at")).replace("Z", "+00:00"))
    except ValueError as exc:
        raise Refused(400, "sent_at is not a time") from exc
    if sent.tzinfo is None or (sent - now) > timedelta(seconds=settings.clock_skew):
        raise Refused(400, "sent_at is ahead of the server's clock by more than clock_skew")
    sources = doc.get("sources")
    if not isinstance(sources, list):
        raise Refused(400, "sources is not a list")
    foreign = sorted({str(s.get("name")) for s in sources if isinstance(s, dict)} - agent["sources"])
    if foreign or not all(isinstance(s, dict) for s in sources):
        raise Refused(403, f"sources not registered to this agent: {', '.join(foreign)}")
    for s in sources:
        try:
            SourceResult.from_dict(s)
        except Exception as exc:  # noqa: BLE001 - any shape error is the agent's
            raise Refused(400, f"source {s.get('name')} does not parse ({type(exc).__name__})") from exc
    doc["_body"], doc["_sha256"] = body, hashlib.sha256(body).hexdigest()
    return doc


def make_push_handler(store: Store, settings: ServerSettings, wake: threading.Event, audit=None):
    from http.server import BaseHTTPRequestHandler  # noqa: PLC0415

    class Handler(BaseHTTPRequestHandler):
        server_version = "keycensus"
        sys_version = ""
        timeout = 60  # a client that stops sending is dropped, so slow clients cannot hold every thread

        def log_message(self, fmt, *args):  # noqa: A002 - the base class's name
            log.debug("push %s - " + fmt, self.client_address[0], *args)

        def _answer(self, status: int, reason: str = "") -> None:
            body = (reason + "\n").encode() if reason else b""
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 - the push port serves nothing
            self._answer(404)

        def do_POST(self):  # noqa: N802
            if self.path != PATH:
                return self._answer(404)
            agent = self.headers.get("KeyCensus-Agent") or ""
            try:
                length = int(self.headers.get("Content-Length") or "-1")
            except ValueError:
                length = -1
            if length < 0:
                return self._answer(411, "Content-Length is required")
            if length > settings.max_result_bytes:
                self._refused(agent, Refused(413, "the result is over max_result_mb"), None)
                self.close_connection = True
                return None
            raw = self.rfile.read(length)
            sha = hashlib.sha256(raw).hexdigest()
            try:
                doc = check(store, settings, raw, self.headers)
            except Refused as exc:
                return self._refused(agent, exc, sha)
            sigs = {h: self.headers[h] for h in HEADERS.values() if self.headers.get(h)}
            if not store.accept(agent, doc["seq"], doc["sent_at"], doc["sources"], doc["_sha256"], doc["_body"], sigs):
                return self._refused(agent, Refused(409, "a newer result from this agent was accepted"), sha)
            if audit:
                audit.write("result.accepted", agent=agent, seq=doc["seq"], sent_at=doc["sent_at"],
                            sources=[s["name"] for s in doc["sources"]],
                            assets=sum(len(s.get("assets") or []) for s in doc["sources"]),
                            sha256=doc["_sha256"], client=self.client_address[0])  # fmt: skip
            log.info("accepted result %s from agent %s (%d source(s))", doc["seq"], agent, len(doc["sources"]))
            wake.set()
            return self._answer(202)

        def _refused(self, agent: str, exc: Refused, sha: str | None) -> None:
            log.warning("refused a result from %r (%s): %s", agent[:64], self.client_address[0], exc.reason)
            if audit:
                audit.write("result.refused", agent=agent[:64], status=exc.status, reason=exc.reason,
                            sha256=sha, client=self.client_address[0])  # fmt: skip
            self._answer(exc.status, exc.reason)

    return Handler
