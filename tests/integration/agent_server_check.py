#!/usr/bin/env python3
"""Agents and the central server across network namespaces (docs/AGENT-SERVER.md, "Tests in CI").

Run as root: three namespaces, each agent joined to the server by its own veth pair, and each agent
namespace dropping every new inbound connection, as a zone's firewall would. Agent A scans a SoftHSM
token and a TLS server inside its own namespace; agent B scans a folder of certificates. The server takes
their results over HTTPS and serves the merged inventory on its loopback.

    sudo -E env PATH="$PATH" python tests/integration/agent_server_check.py
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRV, A, B = "kcsrv", "kcza", "kczb"
NET = {A: ("10.78.1.1", "10.78.1.2"), B: ("10.78.2.1", "10.78.2.2")}  # (server side, agent side)
PUSH, READ = 9743, 9742
PY = sys.executable
TOKEN = "agent-server-lab-token-0123456789"
SOFTHSM = next((p for p in ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so")
                if Path(p).exists()), None)  # fmt: skip
procs: list[subprocess.Popen] = []


def sh(*cmd: str, ns: str | None = None, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    full = (["ip", "netns", "exec", ns] if ns else []) + list(cmd)
    res = subprocess.run(full, capture_output=True, text=True, env=env)
    if check and res.returncode:
        sys.exit(f"{' '.join(full)} failed ({res.returncode}):\n{res.stdout}{res.stderr}")
    return res


def kc(*args: str, ns: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return sh(PY, "-m", "keycensus.cli", *args, ns=ns, check=check, env=env)


def ok(cond: bool, what: str) -> None:
    print(("ok    " if cond else "FAIL  ") + what, flush=True)
    if not cond:
        raise SystemExit(1)


def setup(d: Path) -> None:
    for ns in (SRV, A, B):
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "set", "lo", "up", ns=ns)
    for i, ns in enumerate((A, B), 1):
        srv_ip, ag_ip = NET[ns]
        sh("ip", "link", "add", f"kcs{i}", "type", "veth", "peer", "name", f"kca{i}")
        sh("ip", "link", "set", f"kcs{i}", "netns", SRV)
        sh("ip", "link", "set", f"kca{i}", "netns", ns)
        sh("ip", "addr", "add", f"{srv_ip}/24", "dev", f"kcs{i}", ns=SRV)
        sh("ip", "addr", "add", f"{ag_ip}/24", "dev", f"kca{i}", ns=ns)
        sh("ip", "link", "set", f"kcs{i}", "up", ns=SRV)
        sh("ip", "link", "set", f"kca{i}", "up", ns=ns)
        # the zone's firewall: replies to the agent's own connections only, nothing new comes in
        rules = (
            "add table inet zone; add chain inet zone in { type filter hook input priority 0; policy accept; }; "
            f'add rule inet zone in iifname "kca{i}" ct state established,related accept; '
            f'add rule inet zone in iifname "kca{i}" drop'
        )
        sh("nft", rules, ns=ns)
    # the server's TLS certificate, for both of its addresses
    san = "subjectAltName=" + ",".join(f"IP:{NET[ns][0]}" for ns in (A, B))
    sh("openssl", "req", "-x509", "-nodes", "-days", "2", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
       "-subj", "/CN=kc-server", "-addext", san, "-keyout", f"{d}/srv.key", "-out", f"{d}/srv.crt")  # fmt: skip


def agent_config(d: Path, name: str, sources: list[dict], server_name: str = "kc-lab") -> Path:
    import yaml

    cfg = {"agent": {"name": name, "server": f"https://{NET[name][0]}:{PUSH}", "server_name": server_name,
                     "ca_file": f"{d}/srv.crt", "private_key_file": f"{d}/{name}.pem",
                     "spool": f"{d}/{name}-spool", "timeout": 5}, "sources": sources}  # fmt: skip
    path = d / f"{name}-{server_name}.yml"
    path.write_text(yaml.safe_dump(cfg))
    return path


def start_server(d: Path) -> subprocess.Popen:
    log = (d / "server.log").open("a")
    env = {**os.environ, "KC_READ_TOKEN": TOKEN}
    p = subprocess.Popen(
        [
            "ip",
            "netns",
            "exec",
            SRV,
            PY,
            "-m",
            "keycensus.cli",
            "server",
            "run",
            "-c",
            f"{d}/server.yml",
            "--interval",
            "1h",
            "-v",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    procs.append(p)
    for _ in range(60):
        if sh("curl", "-sk", "-o", "/dev/null", f"https://127.0.0.1:{PUSH}/", ns=SRV, check=False).returncode == 0:
            return p
        time.sleep(0.5)
    sys.exit("server did not start:\n" + (d / "server.log").read_text())


def inventory(want_sources: set[str], timeout: float = 60) -> dict:
    """The server's merged inventory, once it has a rebuild that covers want_sources."""
    deadline = time.time() + timeout
    inv: dict = {}
    while time.time() < deadline:
        res = sh(
            "curl",
            "-sf",
            "-H",
            f"Authorization: Bearer {TOKEN}",
            f"http://127.0.0.1:{READ}/inventory.json",
            ns=SRV,
            check=False,
        )
        if res.returncode == 0:
            inv = json.loads(res.stdout)
            if want_sources <= {a["source"] for a in inv.get("assets", [])}:
                return inv
        time.sleep(1)
    return inv


def audit(d: Path, event: str) -> list[dict]:
    return [e for e in map(json.loads, (d / "audit.jsonl").read_text().splitlines()) if e["event"] == event]


def run(d: Path) -> None:
    import yaml

    setup(d)
    # agent A's zone: a TLS server and a SoftHSM token, both inside its namespace
    sh("openssl", "req", "-x509", "-nodes", "-days", "30", "-newkey", "rsa:2048", "-subj", "/CN=pci-app",
       "-keyout", f"{d}/app.key", "-out", f"{d}/app.crt")  # fmt: skip
    tls = subprocess.Popen(["ip", "netns", "exec", A, "openssl", "s_server", "-accept", "8443", "-cert",
                            f"{d}/app.crt", "-key", f"{d}/app.key", "-quiet"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)  # fmt: skip
    procs.append(tls)
    hsm_env = {**os.environ, "SOFTHSM2_CONF": f"{d}/softhsm2.conf", "KC_PIN": "1234"}
    (d / "tokens").mkdir()
    (d / "softhsm2.conf").write_text(f"directories.tokendir = {d}/tokens\nobjectstore.backend = file\n")
    sh("softhsm2-util", "--init-token", "--free", "--label", "pci", "--pin", "1234", "--so-pin", "5678", env=hsm_env)
    make_key = (
        f"import pkcs11; t = pkcs11.lib({SOFTHSM!r}).get_token(token_label='pci'); "
        "s = t.open(rw=True, user_pin='1234'); "
        "s.generate_keypair(pkcs11.KeyType.RSA, 2048, store=True, label='sign'); s.close()"
    )
    sh(PY, "-c", make_key, env=hsm_env)
    (d / "plant-certs").mkdir()
    for cert in (ROOT / "tests/fixtures/cbom/estate").glob("*.crt"):
        shutil.copy(cert, d / "plant-certs")

    for name in (A, B):
        sh(PY, "-m", "keycensus.cli", "keygen", "--out", f"{d}/{name}")
    (d / "server.yml").write_text(yaml.safe_dump({
        "server": {"name": "kc-lab", "listen": "0.0.0.0", "port": PUSH, "state": f"{d}/server.db",
                   "tls": {"cert_file": f"{d}/srv.crt", "key_file": f"{d}/srv.key"}, "rebuild_after": "1s",
                   "max_result_mb": 1},
        "serve": {"port": READ, "auth": {"tokens": [{"name": "lab", "token_env": "KC_READ_TOKEN"}]}},
        "audit": {"path": f"{d}/audit.jsonl"},
    }))  # fmt: skip
    kc("server", "agents", "add", A, "-c", f"{d}/server.yml", "--key", f"{d}/{A}.pub.pem", "--zone", "pci",
       "--sources", "pci-tls,pci-hsm", ns=SRV)  # fmt: skip
    kc("server", "agents", "add", B, "-c", f"{d}/server.yml", "--key", f"{d}/{B}.pub.pem", "--zone", "plant",
       "--sources", "plant-certs", ns=SRV)  # fmt: skip
    a_cfg = agent_config(d, A, [{"name": "pci-tls", "type": "tls", "endpoints": ["127.0.0.1:8443"]},
                                {"name": "pci-hsm", "type": "pkcs11", "module": SOFTHSM, "token_label": "pci",
                                 "pin_env": "KC_PIN", "hardware_backed": False}])  # fmt: skip
    b_cfg = agent_config(d, B, [{"name": "plant-certs", "type": "pem", "paths": [f"{d}/plant-certs"]}])

    # 6 (first half): the server is not up yet, so agent A's first result waits in its spool
    res = kc("agent", "-c", str(a_cfg), "--once", ns=A, check=False, env=hsm_env)
    ok(res.returncode == 1 and "waiting 1" in res.stdout, "server down: agent A's result waits in its spool")
    queued = sorted((d / f"{A}-spool").glob("*.json.gz"))[0]
    captured = (
        queued.read_bytes(),
        json.loads(queued.with_name(queued.name.replace("json.gz", "sig.json")).read_text()),
    )

    server = start_server(d)
    # 1: both zones in one inventory
    ok("sent 2" in kc("agent", "-c", str(a_cfg), "--once", ns=A, env=hsm_env).stdout,
       "agent A sends its queued result and a new one, oldest first")  # fmt: skip
    ok("sent 1" in kc("agent", "-c", str(b_cfg), "--once", ns=B).stdout, "agent B sends its result")
    inv = inventory({"pci-tls", "pci-hsm", "plant-certs"})
    by_src: dict[str, list] = {}
    for a in inv.get("assets", []):
        by_src.setdefault(a["source"], []).append(a)
    ok(
        set(by_src) == {"pci-tls", "pci-hsm", "plant-certs"},
        f"merged inventory has all three sources ({sorted(by_src)})",
    )
    ok({a["extra"]["agent"] for a in by_src["pci-hsm"]} == {A}, "each asset records the agent that saw it")
    ok(any(a["kind"] == "library" and a["extra"].get("hsm") for a in by_src["pci-hsm"]), "the HSM token came through")
    seqs = [e["result_seq"] for e in audit(d, "result.accepted") if e["agent"] == A]
    ok(seqs == sorted(seqs) and len(seqs) == 2, "agent A's results were accepted in order")

    # 2: the server cannot connect into a zone, and the results still arrived
    probe = sh("curl", "-sk", "--max-time", "3", f"https://{NET[A][1]}:8443/", ns=SRV, check=False)
    ok(probe.returncode != 0, "the server cannot open a connection into agent A's zone")

    # 3: a replayed result, one changed byte, and a result for another server
    codes = post_in_zone(d, A, captured[0], captured[1])
    ok(codes == 409, f"a replayed result is refused (409, got {codes})")
    raw = bytearray(gzip.decompress(captured[0]))
    raw[raw.index(b'"agent"') + 10] ^= 1
    ok(post_in_zone(d, A, gzip.compress(bytes(raw)), captured[1]) == 403, "a result with one changed byte is refused")
    other = agent_config(d, A, [{"name": "pci-tls", "type": "tls", "endpoints": ["127.0.0.1:8443"]}],
                         server_name="kc-staging")  # fmt: skip
    ok("refused 1" in kc("agent", "-c", str(other), "--once", ns=A, check=False).stdout,
       "a result signed for another server is refused")  # fmt: skip

    # 4: agent B claims agent A's source
    steal = agent_config(d, B, [{"name": "pci-tls", "type": "pem", "paths": [f"{d}/plant-certs"]}],
                         server_name="kc-lab")  # fmt: skip
    before = sorted(a["id"] for a in inventory(set()).get("assets", []) if a["source"] == "pci-tls")
    ok("refused 1" in kc("agent", "-c", str(steal), "--once", ns=B, check=False).stdout,
       "agent B cannot report agent A's source")  # fmt: skip
    after = sorted(a["id"] for a in inventory(set()).get("assets", []) if a["source"] == "pci-tls")
    ok(before == after and before, "agent A's assets are unchanged")

    # 5: revoke agent B; its assets stay, not observed
    kc("server", "agents", "revoke", B, "-c", f"{d}/server.yml", "--reason", "lab", ns=SRV)
    ok("refused 1" in kc("agent", "-c", str(b_cfg), "--once", ns=B, check=False).stdout,
       "a revoked agent's result is refused")  # fmt: skip
    kc("agent", "-c", str(a_cfg), "--once", ns=A, env=hsm_env)  # wakes a rebuild
    time.sleep(3)
    plant = [a for a in inventory({"plant-certs"}).get("assets", []) if a["source"] == "plant-certs"]
    ok(plant and not any(a["observed"] for a in plant), "agent B's assets are kept, marked not observed")

    # 6: an outage of three runs, then the queue arrives in order and nothing closed
    open_before = {(f["rule_id"], f["asset_id"]) for f in inventory(set())["findings"] if f["source"] != "plant-certs"}
    sh("nft", f"add table inet cut; add chain inet cut out {{ type filter hook output priority 0; }}; "
       f"add rule inet cut out ip daddr {NET[A][0]} drop", ns=A)  # fmt: skip
    for _ in range(3):
        kc("agent", "-c", str(a_cfg), "--once", ns=A, check=False, env=hsm_env)
    waiting = len(list((d / f"{A}-spool").glob("*.json.gz")))
    ok(waiting == 3, f"three results wait in agent A's spool ({waiting})")
    sh("nft", "delete table inet cut", ns=A)
    before_n = len(audit(d, "result.accepted"))
    ok(
        "sent 4" in kc("agent", "-c", str(a_cfg), "--once", ns=A, env=hsm_env).stdout,
        "the queue arrives with the new result",
    )
    seqs = [e["result_seq"] for e in audit(d, "result.accepted")[before_n:]]
    ok(seqs == sorted(seqs) and len(seqs) == 4, "in order")
    time.sleep(3)
    open_after = {(f["rule_id"], f["asset_id"]) for f in inventory(set())["findings"] if f["source"] != "plant-certs"}
    ok(open_before <= open_after, "no finding closed across the outage")

    # 7: restart
    server.terminate()
    server.wait(10)
    start_server(d)
    rows = json.loads(kc("server", "agents", "list", "-c", f"{d}/server.yml", "--json", ns=SRV).stdout)
    ok({r["name"]: r["status"] for r in rows} == {A: "active", B: "revoked"}, "agents survive a restart")
    ok(post_in_zone(d, A, captured[0], captured[1]) == 409, "the last seq survives a restart")
    inv = inventory({"pci-tls", "pci-hsm", "plant-certs"})
    ok({"pci-tls", "pci-hsm", "plant-certs"} <= {a["source"] for a in inv["assets"]}, "results survive a restart")

    # 0.43.0: backup while running, verify every stored result, restore onto a stopped server
    kc("server", "backup", f"{d}/backup.db", "-c", f"{d}/server.yml", ns=SRV)
    res = kc("server", "verify", "-c", f"{d}/server.yml", ns=SRV)
    ok(
        " 0 do not" in res.stdout and "chain intact" in res.stdout,
        f"every stored result verifies ({res.stdout.strip()})",
    )
    kc("agent", "-c", str(a_cfg), "--once", ns=A, env=hsm_env)  # one more result after the backup
    server = [p for p in procs if p.args[-1] == "-v"][-1]
    server.terminate()
    server.wait(10)
    kc("server", "restore", f"{d}/backup.db", "-c", f"{d}/server.yml", "--force", ns=SRV)
    start_server(d)
    ok("sent 1" in kc("agent", "-c", str(a_cfg), "--once", ns=A, env=hsm_env).stdout,
       "a server restored from backup takes the agent's next result")  # fmt: skip
    inv = inventory({"pci-tls", "pci-hsm", "plant-certs"})
    ok(
        {"pci-tls", "pci-hsm", "plant-certs"} <= {a["source"] for a in inv["assets"]},
        "the restored server has every source",
    )

    # 8: size limits (max_result_mb: 1)
    big = post_in_zone(d, A, b"x" * (2 * 1024 * 1024), captured[1])
    ok(big == 413, f"a result over max_result_mb is refused ({big})")
    bomb = gzip.compress(b"{" + b" " * (12 * 1024 * 1024) + b"}")
    ok(post_in_zone(d, A, bomb, captured[1]) == 413, "a result that decompresses past the limit is refused")
    refused = {e["reason"] for e in audit(d, "result.refused")}
    ok(len(refused) >= 5, f"every refusal is in the audit log ({len(refused)} reasons)")
    res = kc("audit", "verify", f"{d}/audit.jsonl", ns=SRV, check=False)
    ok(res.returncode == 0 and "chain intact" in res.stdout, f"the server's audit log verifies ({res.stdout.strip()})")
    print("\nall agent and server checks passed")


def post_in_zone(d: Path, ns: str, body: bytes, sigs: dict) -> int:
    """POST from inside the agent's namespace, as something on that network would."""
    (d / "post.bin").write_bytes(body)
    hdrs = [x for h, v in sigs.items() for x in ("-H", f"{h}: {v}")]
    res = sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", f"{d}/srv.crt", "-X", "POST",
             "-H", f"KeyCensus-Agent: {ns}", "-H", "Content-Encoding: gzip", "-H", "Content-Type: application/json",
             *hdrs, "--data-binary", f"@{d}/post.bin", f"https://{NET[ns][0]}:{PUSH}/v1/results", ns=ns,
             check=False)  # fmt: skip
    return int(res.stdout or 0)


def main() -> None:
    if os.geteuid() != 0:
        sys.exit("run as root (network namespaces)")
    if not SOFTHSM:
        sys.exit("SoftHSM is not installed")
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        os.environ.pop(var, None)  # the namespaces have no route to a proxy; agents talk to the server directly
    d = Path(tempfile.mkdtemp(prefix="kc-agents-"))
    os.chdir(ROOT)
    try:
        run(d)
    except SystemExit:
        log = d / "server.log"
        if log.exists():
            print("---- server.log (last 40 lines)\n" + "\n".join(log.read_text().splitlines()[-40:]))
        raise
    finally:
        for p in procs:
            p.terminate()
        for ns in (SRV, A, B):
            sh("ip", "netns", "del", ns, check=False)


if __name__ == "__main__":
    main()
