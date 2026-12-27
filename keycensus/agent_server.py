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
    retention: float | None = 90 * 86400.0  # keep older results this long; None keeps them all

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
                   rebuild_after=_seconds(str(b.get("rebuild_after", "60s"))),
                   retention=None if str(b.get("retention", "90d")).lower() in ("forever", "none")
                   else _seconds(str(b.get("retention", "90d"))))  # fmt: skip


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
    """One SQLite file: agents, which sources each may report, each source's latest result, and every accepted
    result's signed bundle for the retention period."""

    VERSION = 1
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
      agent TEXT NOT NULL, seq INTEGER NOT NULL, sent_at TEXT NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL,
      signatures TEXT NOT NULL, public_keys TEXT NOT NULL, PRIMARY KEY (agent, seq));
    CREATE TABLE IF NOT EXISTS history (
      source TEXT NOT NULL, agent TEXT NOT NULL, seq INTEGER NOT NULL, sent_at TEXT NOT NULL,
      PRIMARY KEY (source, seq));
    CREATE INDEX IF NOT EXISTS history_time ON history(source, sent_at);
    """
    # 0.42.0 kept one bundle per agent, without its time or the key that signed it
    _MIGRATE_0 = """
    ALTER TABLE bundles RENAME TO bundles_0;
    CREATE TABLE bundles (
      agent TEXT NOT NULL, seq INTEGER NOT NULL, sent_at TEXT NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL,
      signatures TEXT NOT NULL, public_keys TEXT NOT NULL, PRIMARY KEY (agent, seq));
    INSERT INTO bundles SELECT b.agent, b.seq, COALESCE(a.last_report, ''), b.sha256, b.body, b.signatures,
      a.public_keys FROM bundles_0 b JOIN agents a ON a.name = b.agent;
    DROP TABLE bundles_0;
    INSERT OR IGNORE INTO history SELECT source, agent, seq, sent_at FROM results;
    """

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        new = not path.exists()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if new:
            path.chmod(0o600)
        self.lock = threading.Lock()
        self.path = path
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > self.VERSION:
            raise ServerError(f"{path} was written by a newer keycensus (store version {version})")
        old = not new and version == 0 and self._one("SELECT 1 FROM sqlite_master WHERE name='bundles'")
        if old:
            self.db.execute("CREATE TABLE IF NOT EXISTS history (source TEXT NOT NULL, agent TEXT NOT NULL, "
                            "seq INTEGER NOT NULL, sent_at TEXT NOT NULL, PRIMARY KEY (source, seq))")  # fmt: skip
            self.db.executescript("BEGIN;" + self._MIGRATE_0 + "COMMIT;")
            log.info("upgraded %s from the 0.42.0 layout", path)
        self.db.executescript(self.SCHEMA)
        self.db.execute(f"PRAGMA user_version={self.VERSION}")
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
                self.db.execute("INSERT OR REPLACE INTO history(source, agent, seq, sent_at) VALUES (?,?,?,?)",
                                (s["name"], agent, seq, sent_at))  # fmt: skip
            pub = self._one("SELECT public_keys FROM agents WHERE name=?", agent)[0]
            self.db.execute("INSERT OR REPLACE INTO bundles(agent, seq, sent_at, sha256, body, signatures, "
                            "public_keys) VALUES (?,?,?,?,?,?,?)",
                            (agent, seq, sent_at, sha, zlib.compress(body), json.dumps(sigs), pub))  # fmt: skip
            self.db.execute("COMMIT")
        return True

    # ---- retention, the past, and evidence ---------------------------------
    def prune(self, keep_seconds: float | None, now: datetime | None = None) -> int:
        """Drop results sent longer ago than the retention period. Each source's latest result always stays."""
        if keep_seconds is None:
            return 0
        cutoff = iso((now or utcnow()) - timedelta(seconds=keep_seconds))
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM history WHERE sent_at < ? AND seq NOT IN "
                            "(SELECT seq FROM results WHERE results.source = history.source)", (cutoff,))  # fmt: skip
            cur = self.db.execute("DELETE FROM bundles WHERE sent_at < ? AND NOT EXISTS "
                                  "(SELECT 1 FROM history h WHERE h.agent = bundles.agent AND h.seq = bundles.seq)",
                                  (cutoff,))  # fmt: skip
            self.db.execute("COMMIT")
        return cur.rowcount

    def _source_from_bundle(self, agent: str, seq: int, source: str) -> dict | None:
        row = self._one("SELECT body FROM bundles WHERE agent=? AND seq=?", agent, seq)
        if not row:
            return None
        doc = json.loads(zlib.decompress(row[0]))
        return next((s for s in doc.get("sources", []) if s.get("name") == source), None)

    def results_at(self, at: datetime, stale_after: float) -> list[SourceResult]:
        """The inventory's sources as the server knew them at `at`: each source's newest result sent at or
        before then, kept within the retention period. A source whose result at that time was older than
        stale_after is marked not observed, as it would have been then."""
        cutoff = iso(at)
        zones = {r[0]: r[1] for r in self.db.execute("SELECT name, zone FROM agents")}
        rows = self.db.execute(
            "SELECT h.source, h.agent, h.seq, h.sent_at FROM history h JOIN "
            "(SELECT source, MAX(sent_at) AS t FROM history WHERE sent_at <= ? GROUP BY source) m "
            "ON h.source = m.source AND h.sent_at = m.t ORDER BY h.source",
            (cutoff,),
        ).fetchall()
        out = []
        for source, agent, seq, sent_at in rows:
            d = self._source_from_bundle(agent, seq, source)
            if d is None:
                continue
            r = SourceResult.from_dict(d)
            for a in r.assets:
                a.extra = {**a.extra, "agent": agent, **({"zone": zones.get(agent)} if zones.get(agent) else {})}
            sent = datetime.fromisoformat(sent_at.replace("Z", "+00:00"))
            if (at - sent).total_seconds() > stale_after:
                why = f"agent {agent} had not reported since {sent:%Y-%m-%d %H:%M} UTC"
                r.error = why
                for a in r.assets:
                    a.observed = False
                    a.extra = {**a.extra, "not_observed_because": why}
                r.carried = len(r.assets)
            out.append(r)
        return out

    def verify(self, registered: dict[str, set[str]] | None = None) -> dict[str, int]:
        """Check every stored bundle against the signatures it arrived with and the agent key that was registered
        when it was accepted. With `registered` ({agent: fingerprints}, from the audit log), each bundle's key must
        also be one the audit log shows registered for that agent, so a database edit that swaps a result and
        its stored key together is caught. Counts of bundles that verify, and of those that do not."""
        counts = {"verified": 0, "failed": 0}
        for agent, seq, sha, body, sigs, pub in self.db.execute(
            "SELECT agent, seq, sha256, body, signatures, public_keys FROM bundles ORDER BY agent, seq"
        ).fetchall():
            ok = False
            try:
                raw = zlib.decompress(body)
                keys = load_public_keys(pub.encode(), agent)
                signed = json.loads(sigs)
                msg = signing_input(raw)
                ok = hashlib.sha256(raw).hexdigest() == sha and all(
                    key.verify(base64.b64decode(signed[HEADERS[alg]]), msg) is None for alg, key in keys.keys.items()
                )
                if ok and registered is not None:
                    known = registered.get(agent, set())
                    ok = all(fp in known for fp in keys.fingerprints().values())
                    if not ok:
                        log.error("bundle %d from agent %s: its key is not one the audit log registered", seq, agent)
            except (InvalidSignature, KeyError, ValueError, zlib.error, ServerError):
                ok = False
            counts["verified" if ok else "failed"] += 1
            if not ok:
                log.error("bundle %d from agent %s does not verify", seq, agent)
        return counts

    def backup(self, dest: Path) -> dict[str, int]:
        """A consistent copy while the server runs (SQLite's online backup), checked once written."""
        if dest.exists():
            raise ServerError(f"{dest} exists; give a new file name")
        dest.parent.mkdir(parents=True, exist_ok=True)
        out = sqlite3.connect(dest)
        try:
            with self.lock:
                self.db.backup(out)
            dest.chmod(0o600)
            return _check_copy(out, dest)
        finally:
            out.close()

    def counts(self) -> dict[str, int]:
        return {t: self._one(f"SELECT COUNT(*) FROM {t}")[0]  # noqa: S608 - fixed table names
                for t in ("agents", "sources", "results", "history", "bundles")}  # fmt: skip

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
                audit.write("result.accepted", agent=agent, result_seq=doc["seq"], sent_at=doc["sent_at"],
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


def _check_copy(db: sqlite3.Connection, path: Path) -> dict[str, int]:
    ok = db.execute("PRAGMA integrity_check").fetchone()[0]
    if ok != "ok":
        raise ServerError(f"{path}: integrity check failed: {ok}")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version != Store.VERSION:
        raise ServerError(f"{path}: store version {version}, expected {Store.VERSION}")
    return {t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608 - fixed table names
            for t in ("agents", "sources", "results", "history", "bundles")}  # fmt: skip


def restore(backup: Path, state: Path, force: bool = False) -> dict[str, int]:
    """Put a backup in place of the server's state file. The server must be stopped."""
    src = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    try:
        counts = _check_copy(src, backup)
        if state.exists() and not force:
            raise ServerError(f"{state} exists; stop the server and pass --force to replace it")
        for suffix in ("", "-wal", "-shm"):
            Path(str(state) + suffix).unlink(missing_ok=True)
        state.parent.mkdir(parents=True, exist_ok=True)
        out = sqlite3.connect(state)
        try:
            src.backup(out)
        finally:
            out.close()
        state.chmod(0o600)
        return counts
    finally:
        src.close()


def registered_keys(audit_path: Path) -> dict[str, set[str]]:
    """{agent: every key fingerprint the audit log shows registered for it (agent.added, agent.rekeyed)}."""
    out: dict[str, set[str]] = {}
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") in ("agent.added", "agent.rekeyed") and isinstance(e.get("keys"), dict):
            out.setdefault(str(e.get("agent")), set()).update(str(v) for v in e["keys"].values())
    return out
