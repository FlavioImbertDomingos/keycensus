"""Agents and the central server (docs/AGENT-SERVER.md), over real HTTP on loopback.

Each test stands up the push endpoint and two agents, each with a pem source of its own, and checks one of
the design's rules: results are signed, for this server, with a rising sequence number; an agent reports
only its own sources; and a silent or revoked agent never makes a key disappear.
"""

from __future__ import annotations

import gzip
import json
import shutil
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from keycensus.agent import AgentSettings, Spool, build, drain, run_once, send
from keycensus.agent_server import ServerSettings, Store, make_push_handler
from keycensus.analysis.policy import Policy
from keycensus.audit import AuditLog
from keycensus.cli import main
from keycensus.config import load
from keycensus.model import utcnow
from keycensus.scanner import finish
from keycensus.signing import keygen

CERTS = Path(__file__).parent / "fixtures" / "cbom" / "estate"


class Lab:
    """A server's push endpoint, and helpers to make agents for it."""

    def __init__(self, tmp: Path, name: str = "kc-prod"):
        self.tmp = tmp
        self.settings = ServerSettings(name=name, state=tmp / "server.db", port=0, rebuild_after=0)
        self.store = Store(self.settings.state)
        self.audit = AuditLog.from_config({"path": str(tmp / "audit.jsonl")})
        self.wake = threading.Event()
        handler = make_push_handler(self.store, self.settings, self.wake, self.audit)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"

    def agent(self, name: str, sources: list[str], register: bool = True, server_name: str | None = None):
        d = self.tmp / name
        (d / "certs").mkdir(parents=True)
        for cert in sorted(CERTS.glob("*.crt"))[: len(sources) + 1]:
            shutil.copy(cert, d / "certs" / cert.name)
        key, pub = keygen(d / "agent")
        cfg = {
            "agent": {"name": name, "server": self.url, "server_name": server_name or self.settings.name,
                      "private_key_file": str(key), "spool": str(d / "spool"), "allow_http": True},
            "sources": [{"name": s, "type": "pem", "paths": [str(d / "certs")]} for s in sources],
        }  # fmt: skip
        (d / "agent.yml").write_text(yaml.safe_dump(cfg))
        if register:
            keys = self.store.add(name, pub.read_bytes(), "zone-" + name, sources, "test")
            self.audit.write("agent.added", agent=name, sources=sources, keys=keys.fingerprints(), by="test")
        config = load(d / "agent.yml")
        return config, AgentSettings.from_config(config.agent, config.base_dir), pub

    def inventory(self, stale_after: float = 3600):
        config = load_server_config(self.tmp)
        return finish(config, Policy.default(), self.store.results(stale_after))

    def events(self, kind: str) -> list[dict]:
        lines = (self.tmp / "audit.jsonl").read_text().splitlines()
        return [e for e in map(json.loads, lines) if e["event"] == kind]

    def close(self):
        self.http.shutdown()


def load_server_config(tmp: Path):
    p = tmp / "server.yml"
    if not p.exists():
        p.write_text(yaml.safe_dump({"server": {"name": "kc-prod", "state": "server.db"}, "sources": []}))
    return load(p)


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    yield lab
    lab.close()


def test_two_zones_merge_into_one_inventory(lab):
    a_cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    b_cfg, b, _ = lab.agent("plant", ["plant-certs"])
    assert run_once(a_cfg, a)["sent"] == 1
    assert run_once(b_cfg, b)["sent"] == 1
    assert lab.wake.is_set()

    inv = lab.inventory()
    by_source = {}
    for asset in inv.assets:
        by_source.setdefault(asset.source, []).append(asset)
    assert set(by_source) == {"pci-tls", "plant-certs"}
    assert {x.extra["agent"] for x in by_source["pci-tls"]} == {"pci-east"}
    assert {x.extra["zone"] for x in by_source["plant-certs"]} == {"zone-plant"}
    assert all(x.observed for x in inv.assets)
    assert inv.findings  # graded once, centrally, with the server's policy
    (acc,) = [e for e in lab.events("result.accepted") if e["agent"] == "pci-east"]
    assert acc["sources"] == ["pci-tls"] and acc["assets"] == len(by_source["pci-tls"])
    assert not list(a.spool.glob("*.json.gz"))  # sent results leave the spool


def test_the_audit_log_chain_stays_intact(lab):
    """result.accepted once overwrote the log's own seq with the agent's, breaking the chain (0.42.0)."""
    from keycensus import audit

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    for _ in range(2):
        assert run_once(cfg, a)["sent"] == 1
    body, sigs = build(a, [], 1, None)
    assert send(a, body, sigs)[0] == 409  # a refusal is logged too
    ok, n, message = audit.verify(lab.tmp / "audit.jsonl")
    assert ok and n == 4, message
    with pytest.raises(ValueError, match="reserved"):
        lab.audit.write("x", seq=5)


def test_two_writers_keep_one_chain(tmp_path):
    """The server and the CLI commands beside it (agents add, revoke, backup) append to one audit log."""
    from keycensus import audit

    path = tmp_path / "audit.jsonl"
    server, cli = audit.AuditLog(path), audit.AuditLog(path)
    server.write("result.accepted", agent="a")
    cli.write("agent.revoked", agent="b")  # another process, opened before the server's write
    server.write("result.refused", agent="b")
    cli.write("server.backup", dest="x")
    ok, n, message = audit.verify(path)
    assert ok and n == 4, message


def test_replayed_result_is_refused(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    spool = Spool(a.spool, 24)
    body, sigs = build(a, [], spool.next_seq(), None)
    assert send(a, body, sigs)[0] == 202
    status, reason = send(a, body, sigs)  # the same bytes again, as captured off the wire
    assert status == 409 and "seq" in reason
    assert lab.events("result.refused")[-1]["status"] == 409


def test_result_for_another_server_is_refused(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"], server_name="kc-staging")
    counts = run_once(cfg, a)
    assert counts["refused"] == 1 and counts["sent"] == 0
    assert "another server" in lab.events("result.refused")[-1]["reason"]
    assert list((a.spool / "refused").glob("*.json.gz"))  # kept for a person, never sent again
    assert run_once(cfg, a)["refused"] == 1  # the next run's result is refused on its own, not re-sent


@pytest.mark.parametrize("where", ["body", "signature"])
def test_one_changed_byte_is_refused(lab, where):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    if where == "body":
        raw = bytearray(gzip.decompress(body))
        raw[raw.index(b"pci-east")] ^= 1
        body = gzip.compress(bytes(raw))
    else:
        h = "KeyCensus-Signature-ML-DSA-65"
        sigs[h] = ("A" if sigs[h][0] != "A" else "B") + sigs[h][1:]
    status, reason = send(a, body, sigs)
    assert status == 403 and "does not verify" in reason
    assert lab.store.results(3600)[0].assets == []


def test_a_missing_signature_is_refused(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    del sigs["KeyCensus-Signature-ML-DSA-65"]  # registered with both: both are required
    status, reason = send(a, body, sigs)
    assert status == 403 and "ML-DSA-65 signature is missing" in reason


def test_unknown_agent_is_refused(lab):
    cfg, a, _ = lab.agent("rogue", ["pci-tls"], register=False)
    assert run_once(cfg, a)["refused"] == 1
    assert lab.events("result.refused")[-1]["reason"] == "unknown agent"


def test_an_agent_cannot_report_another_agents_source(lab):
    a_cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(a_cfg, a)["sent"] == 1
    before = [x.id for x in lab.inventory().assets]

    b_cfg, b, _ = lab.agent("plant", ["plant-certs"])
    b_cfg.sources[0].name = "pci-tls"  # plant claims the PCI zone's source, to replace or empty it
    assert run_once(b_cfg, b)["refused"] == 1
    assert "not registered to this agent: pci-tls" in lab.events("result.refused")[-1]["reason"]
    assert [x.id for x in lab.inventory().assets] == before
    assert all(x.extra["agent"] == "pci-east" for x in lab.inventory().assets)


def test_revoked_agent_is_refused_and_its_assets_are_kept(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    seen = {x.id for x in lab.inventory().assets}
    lab.store.revoke("pci-east", "host rebuilt")

    assert run_once(cfg, a)["refused"] == 1
    assert "revoked" in lab.events("result.refused")[-1]["reason"]
    inv = lab.inventory()
    assert {x.id for x in inv.assets} == seen  # kept, never removed
    assert not any(x.observed for x in inv.assets)
    assert all(x.extra["not_observed_because"] == "agent pci-east is revoked" for x in inv.assets)
    src = next(s for s in inv.sources if s.name == "pci-tls")
    assert src.error == "agent pci-east is revoked"
    assert inv.findings and not any(f.verified for f in inv.findings if f.source == "pci-tls")


def test_silent_agent_goes_stale_without_closing_findings(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    fresh = lab.inventory()
    open_before = {(f.rule_id, f.asset_id) for f in fresh.findings}
    later = utcnow() + timedelta(hours=4)
    stale = finish(load_server_config(lab.tmp), Policy.default(), lab.store.results(3 * 3600, now=later))
    assert {(f.rule_id, f.asset_id) for f in stale.findings} == open_before  # nothing closed
    assert not any(x.observed for x in stale.assets)
    assert "has not reported since" in next(s for s in stale.sources if s.name == "pci-tls").error


def test_outage_queues_results_and_sends_them_in_order(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    url = a.server
    a.server = "http://127.0.0.1:9"  # nothing listens: the server is unreachable
    for _ in range(3):
        counts = run_once(cfg, a)
        assert counts["sent"] == 0 and counts["refused"] == 0
    assert counts["waiting"] == 3

    a.server = url
    counts = drain(a, Spool(a.spool, a.spool_max))
    assert counts == {"sent": 3, "duplicate": 0, "refused": 0, "waiting": 0}
    seqs = [e["result_seq"] for e in lab.events("result.accepted")]
    assert seqs == sorted(seqs) and len(seqs) == 3


def test_spool_keeps_the_newest_up_to_its_limit(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    a.server, a.spool_max = "http://127.0.0.1:9", 2
    for _ in range(4):
        run_once(cfg, a)
    spool = Spool(a.spool, 2)
    waiting = spool.waiting()
    assert len(waiting) == 2 and waiting == sorted(waiting)
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in a.spool.glob("*.json.gz"))


def test_server_restart_keeps_agents_seq_and_results(lab, tmp_path):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    assert run_once(cfg, a)["sent"] == 1
    body, sigs = build(a, [], 1, None)  # a low sequence number, for after the restart
    ids = {x.id for x in lab.inventory().assets}
    lab.close()

    lab2 = Lab(tmp_path)  # same state file
    a.server = lab2.url
    assert {x.id for x in lab2.inventory().assets} == ids
    assert send(a, body, sigs)[0] == 409  # last seq survived
    assert run_once(cfg, a)["sent"] == 1
    lab2.close()


def test_size_limits(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    lab.settings.max_result_bytes = 1000
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    status, _ = send(a, b"x" * 2000, sigs)  # over the limit before decompression: never read
    assert status == 413
    bomb = gzip.compress(b"{" + b" " * 20000 + b"}")  # small on the wire, large once decompressed
    assert len(bomb) < 1000
    status, reason = send(a, bomb, sigs)
    assert status == 413 and "decompresses past" in reason


def test_future_sent_at_is_refused_and_late_results_keep_their_time(lab, monkeypatch):
    import keycensus.agent as agent_mod

    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    monkeypatch.setattr(agent_mod, "utcnow", lambda: utcnow() + timedelta(hours=1))
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    status, reason = send(a, body, sigs)
    assert status == 400 and "ahead of the server's clock" in reason

    monkeypatch.setattr(agent_mod, "utcnow", lambda: utcnow() - timedelta(hours=2))
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    assert send(a, body, sigs)[0] == 202  # late, but dated by when the agent sent it
    (row,) = lab.store.agents()
    assert row["last_report"] < (utcnow() - timedelta(hours=1)).isoformat()


def test_cli_registers_lists_and_revokes(tmp_path):
    key, pub = keygen(tmp_path / "a")
    (tmp_path / "server.yml").write_text(yaml.safe_dump({
        "server": {"name": "kc-prod", "state": "server.db"},
        "audit": {"path": str(tmp_path / "audit.jsonl")},
    }))  # fmt: skip
    cfg = str(tmp_path / "server.yml")
    r = CliRunner()
    out = r.invoke(main, ["server", "agents", "add", "pci-east", "-c", cfg, "--key", str(pub), "--zone", "pci",
                          "--sources", "pci-tls,pci-hsm"])  # fmt: skip
    assert out.exit_code == 0, out.output
    assert "ed25519: sha256:" in out.output and "ml-dsa-65: sha256:" in out.output
    dup = r.invoke(main, ["server", "agents", "add", "other", "-c", cfg, "--key", str(pub), "--sources", "pci-tls"])
    assert dup.exit_code != 0 and "belongs to agent pci-east" in dup.output
    rows = json.loads(r.invoke(main, ["server", "agents", "list", "-c", cfg, "--json"]).output)
    assert rows[0]["sources"] == ["pci-hsm", "pci-tls"] and rows[0]["status"] == "active"
    assert r.invoke(main, ["server", "agents", "revoke", "pci-east", "-c", cfg, "--reason", "test"]).exit_code == 0
    events = [json.loads(x)["event"] for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events[-2:] == ["agent.added", "agent.revoked"]


def test_hostile_bodies_are_refused_cleanly(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    import base64

    for doc in (b"[" * 100000 + b"]" * 100000, b"[1, 2]", b"not json"):
        msg = __import__("keycensus.agent", fromlist=["signing_input"]).signing_input(doc)
        sigs = {h: base64.b64encode(a.keys.keys[alg].sign(msg)).decode()
                for alg, h in (("ed25519", "KeyCensus-Signature-Ed25519"),
                               ("ml-dsa-65", "KeyCensus-Signature-ML-DSA-65"))}  # fmt: skip
        status, reason = send(a, gzip.compress(doc), sigs)
        assert status == 400, (doc[:10], status, reason)


def test_revocation_is_only_told_to_the_agent(lab):
    cfg, a, _ = lab.agent("pci-east", ["pci-tls"])
    lab.store.revoke("pci-east", "test")
    body, sigs = build(a, [], Spool(a.spool, 24).next_seq(), None)
    sigs = {h: "AAAA" for h in sigs}  # someone without the agent's key
    status, reason = send(a, body, sigs)
    assert status == 403 and "revoked" not in reason


def test_the_push_port_serves_nothing(lab):
    import urllib.error
    import urllib.request

    for path in ("/", "/report.html", "/v1/results"):
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(lab.url + path, timeout=5)  # noqa: S310 - loopback test server
        assert exc.value.code == 404


def test_config_rules(tmp_path):
    from keycensus.agent import AgentError
    from keycensus.config import ConfigError

    p = tmp_path / "both.yml"
    p.write_text(yaml.safe_dump({"agent": {}, "server": {}, "sources": [{"name": "x", "type": "pem"}]}))
    with pytest.raises(ConfigError, match="not both"):
        load(p)
    key, _ = keygen(tmp_path / "k")
    with pytest.raises(AgentError, match="https"):
        AgentSettings.from_config({"name": "a", "server": "http://x", "server_name": "s", "private_key_file": str(key)})
    from keycensus.agent_server import ServerError

    with pytest.raises(ServerError, match="tls"):
        ServerSettings.from_config({"name": "s", "listen": "0.0.0.0"})
