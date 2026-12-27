"""The server's operational side (0.43.0): retention, the inventory at a past time, verifying stored results,
backup and restore, and upgrading a 0.42.0 state file."""

from __future__ import annotations

import json
import sqlite3
import zlib
from datetime import timedelta

import pytest
import yaml
from click.testing import CliRunner

from keycensus.agent import Spool, build, run_once, send
from keycensus.agent_server import ServerError, Store, restore
from keycensus.cli import main
from keycensus.model import iso, utcnow

from .test_agent_server import Lab


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    yield lab
    lab.close()


def _push(a, when=None, monkeypatch=None, results=()):
    import keycensus.agent as agent_mod

    if when is not None:
        monkeypatch.setattr(agent_mod, "utcnow", lambda: when)
    body, sigs = build(a, list(results), Spool(a.spool, 24).next_seq(), None)
    status, reason = send(a, body, sigs)
    assert status == 202, reason


def _server_yml(lab, **server):
    p = lab.tmp / "server.yml"
    p.write_text(yaml.safe_dump({"server": {"name": "kc-prod", "state": "server.db", **server},
                                 "audit": {"path": str(lab.tmp / "audit.jsonl")}}))  # fmt: skip
    return str(p)


def test_every_result_is_kept_and_retention_drops_old_ones(lab, monkeypatch):
    from keycensus.scanner import collect

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    results = collect(cfg)
    now = utcnow()
    for days in (100, 40, 1):
        _push(a, now - timedelta(days=days), monkeypatch, results)
    assert lab.store.counts()["bundles"] == 3 and lab.store.counts()["history"] == 3

    dropped = lab.store.prune(90 * 86400, now=now)
    assert dropped == 1  # the 100-day-old result
    assert lab.store.counts()["bundles"] == 2

    # the latest result per source always stays, however old
    assert lab.store.prune(3600, now=now + timedelta(days=30)) == 1
    assert lab.store.counts()["bundles"] == 1 and lab.store.results(10**9)[0].assets


def test_inventory_at_a_past_time(lab, monkeypatch, tmp_path):
    from keycensus.scanner import collect

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    full = collect(cfg)
    now = utcnow()
    _push(a, now - timedelta(days=10), monkeypatch, full)  # ten days ago: all the certificates
    one = collect(cfg)
    one[0].assets = one[0].assets[:1]
    _push(a, now - timedelta(days=2), monkeypatch, one)  # two days ago: one certificate left

    then = lab.store.results_at(now - timedelta(days=5), stale_after=30 * 86400)
    later = lab.store.results_at(now, stale_after=30 * 86400)
    assert len(then[0].assets) == len(full[0].assets) > 1
    assert len(later[0].assets) == 1
    assert lab.store.results_at(now - timedelta(days=20), stale_after=86400) == []  # nothing yet then
    stale = lab.store.results_at(now - timedelta(days=5), stale_after=86400)  # 5 days after a report, 1-day limit
    assert stale[0].error.startswith("agent pci-east had not reported since") and not stale[0].assets[0].observed

    out = tmp_path / "then"
    r = CliRunner().invoke(main, ["server", "inventory", "-c", _server_yml(lab), "--at",
                                  iso(now - timedelta(days=5)), "-o", str(out)])  # fmt: skip
    assert r.exit_code == 0, r.output
    inv = json.loads((out / "inventory.json").read_text())
    assert len(inv["assets"]) == len(full[0].assets)
    assert (out / "report.html").exists() and (out / "cbom.json").exists()
    bad = CliRunner().invoke(main, ["server", "inventory", "-c", _server_yml(lab), "--at", "2027-01-01", "-o", "x"])
    assert bad.exit_code != 0 and "time zone" in bad.output


def test_verify_finds_a_changed_stored_result(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    assert run_once(cfg, a)["sent"] == 1
    assert lab.store.verify() == {"verified": 2, "failed": 0}
    r = CliRunner().invoke(main, ["server", "verify", "-c", _server_yml(lab)])
    assert r.exit_code == 0 and "2 result(s) verify, 0 do not" in r.output

    # someone with write access to the database edits a stored result
    db = sqlite3.connect(lab.store.path)
    seq, body = db.execute("SELECT seq, body FROM bundles ORDER BY seq LIMIT 1").fetchone()
    doc = json.loads(zlib.decompress(body))
    doc["sources"][0]["assets"] = doc["sources"][0]["assets"][:1]
    db.execute("UPDATE bundles SET body=? WHERE seq=?", (zlib.compress(json.dumps(doc).encode()), seq))
    db.commit()
    db.close()
    assert lab.store.verify() == {"verified": 1, "failed": 1}
    r = CliRunner().invoke(main, ["server", "verify", "-c", _server_yml(lab)])
    assert r.exit_code == 1 and "1 do not" in r.output


def test_verify_catches_a_result_and_key_swapped_together(lab, tmp_path):
    """Someone with write access replaces a stored result with one they signed, and the stored key with theirs.
    The signatures check out against the swapped key; the audit log shows that key was never registered."""
    from keycensus.agent import signing_input
    from keycensus.signing import keygen, load_private_key

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    mkey, mpub = keygen(tmp_path / "mallory")
    keys = load_private_key({"private_key_file": str(mkey)})
    body = json.dumps({"format": "keycensus-agent-result/1", "agent": "pci-east", "sources": []}).encode()
    import base64

    sigs = {h: base64.b64encode(keys.keys[alg].sign(signing_input(body))).decode()
            for alg, h in (("ed25519", "KeyCensus-Signature-Ed25519"),
                           ("ml-dsa-65", "KeyCensus-Signature-ML-DSA-65"))}  # fmt: skip
    import hashlib

    db = sqlite3.connect(lab.store.path)
    db.execute("UPDATE bundles SET body=?, sha256=?, signatures=?, public_keys=?",
               (zlib.compress(body), hashlib.sha256(body).hexdigest(), json.dumps(sigs), mpub.read_text()))  # fmt: skip
    db.commit()
    db.close()
    assert lab.store.verify() == {"verified": 1, "failed": 0}  # the stored key alone is fooled
    r = CliRunner().invoke(main, ["server", "verify", "-c", _server_yml(lab)])
    assert r.exit_code == 1 and "0 result(s) verify, 1 do not" in r.output, r.output
    assert "chain intact" in r.output


def test_a_rekeyed_agents_older_results_still_verify(lab, tmp_path):
    from keycensus.signing import keygen

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    _, new_pub = keygen(tmp_path / "new")
    lab.store.rekey("pci-east", new_pub.read_bytes())
    assert lab.store.verify() == {"verified": 1, "failed": 0}  # checked against the key it was accepted with


def test_backup_while_running_and_restore(lab, tmp_path):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    yml = _server_yml(lab)
    r = CliRunner().invoke(main, ["server", "backup", str(tmp_path / "b1.db"), "-c", yml])
    assert r.exit_code == 0, r.output
    assert "1 agents" in r.output and "1 bundles" in r.output
    assert (tmp_path / "b1.db").stat().st_mode & 0o777 == 0o600
    again = CliRunner().invoke(main, ["server", "backup", str(tmp_path / "b1.db"), "-c", yml])
    assert again.exit_code != 0 and "exists" in again.output

    assert run_once(cfg, a)["sent"] == 1  # after the backup
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    lab.close()

    with pytest.raises(ServerError, match="--force"):
        restore(tmp_path / "b1.db", lab.store.path)
    r = CliRunner().invoke(main, ["server", "restore", str(tmp_path / "b1.db"), "-c", yml, "--force"])
    assert r.exit_code == 0, r.output
    store = Store(lab.store.path)
    assert store.counts()["bundles"] == 1 and store.agents()[0]["name"] == "pci-east"
    assert store.verify() == {"verified": 1, "failed": 0}
    events = [json.loads(x)["event"] for x in (lab.tmp / "audit.jsonl").read_text().splitlines()]
    assert "server.backup" in events and "server.restored" in events

    lab2 = Lab(tmp_path)  # a server on the restored state takes the agent's next result
    a.server = lab2.url
    assert send(a, body, sigs)[0] == 202
    lab2.close()


def test_restore_refuses_a_damaged_or_foreign_file(tmp_path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database at all" * 100)
    with pytest.raises((ServerError, sqlite3.DatabaseError)):
        restore(bad, tmp_path / "state.db")
    other = tmp_path / "other.db"
    sqlite3.connect(other).execute("CREATE TABLE x (y)").connection.commit()
    with pytest.raises(ServerError, match="store version 0"):
        restore(other, tmp_path / "state.db")
    assert not (tmp_path / "state.db").exists()


def test_upgrades_a_042_state_file(tmp_path):
    from keycensus.signing import keygen

    _, pub = keygen(tmp_path / "a")
    old = tmp_path / "server.db"
    db = sqlite3.connect(old)
    db.executescript("""
    CREATE TABLE agents (name TEXT PRIMARY KEY, zone TEXT, public_keys TEXT NOT NULL, fingerprints TEXT NOT NULL,
      status TEXT NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, last_report TEXT, added_at TEXT NOT NULL,
      added_by TEXT, revoked_at TEXT, revoke_reason TEXT);
    CREATE TABLE sources (name TEXT PRIMARY KEY, agent TEXT NOT NULL REFERENCES agents(name));
    CREATE TABLE results (source TEXT PRIMARY KEY, agent TEXT NOT NULL, seq INTEGER NOT NULL, sent_at TEXT NOT NULL,
      result TEXT NOT NULL, bundle_sha256 TEXT NOT NULL);
    CREATE TABLE bundles (agent TEXT PRIMARY KEY, seq INTEGER NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL,
      signatures TEXT NOT NULL);
    """)
    db.execute("INSERT INTO agents VALUES ('a', NULL, ?, '{}', 'active', 7, '2026-12-26T10:00:00Z', "
               "'2026-12-26T09:00:00Z', 'x', NULL, NULL)", (pub.read_text(),))  # fmt: skip
    db.execute("INSERT INTO sources VALUES ('s', 'a')")
    db.execute("INSERT INTO results VALUES ('s', 'a', 7, '2026-12-26T10:00:00Z', ?, 'h')",
               (json.dumps({"name": "s", "type": "pem", "assets": []}),))  # fmt: skip
    db.execute("INSERT INTO bundles VALUES ('a', 7, 'h', ?, '{}')", (zlib.compress(b"{}"),))
    db.commit()
    db.close()

    store = Store(old)
    assert store.counts() == {"agents": 1, "sources": 1, "results": 1, "history": 1, "bundles": 1}
    row = store._one("SELECT sent_at, public_keys FROM bundles")
    assert row[0] == "2026-12-26T10:00:00Z" and row[1] == pub.read_text()
    assert store.results(10**9)[0].name == "s"
    assert Store(old).counts()["bundles"] == 1  # opening again changes nothing


def test_a_newer_state_file_is_refused(tmp_path):
    p = tmp_path / "server.db"
    db = sqlite3.connect(p)
    db.execute("PRAGMA user_version=99")
    db.commit()
    db.close()
    with pytest.raises(ServerError, match="newer keycensus"):
        Store(p)


def test_retention_setting():
    from keycensus.agent_server import ServerSettings

    assert ServerSettings.from_config({"name": "s"}).retention == 90 * 86400
    assert ServerSettings.from_config({"name": "s", "retention": "400d"}).retention == 400 * 86400
    assert ServerSettings.from_config({"name": "s", "retention": "forever"}).retention is None
