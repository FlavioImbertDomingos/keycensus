#!/usr/bin/env python3
"""How many agents and assets one keycensus server handles: the measured limit in docs/AGENT-SERVER.md.

Registers AGENTS agents, each reporting ASSETS assets across two sources, signs and pushes every result
through the same checks and store a pushed result goes through (no network: this measures the server, not
the link), then times a full rebuild: every source's latest result, carry forward, the policy, and the
inventory, report and CBOM. Prints one JSON line and exits 1 if a limit is exceeded.

    python tests/integration/agent_server_scale.py --agents 50 --assets 2000
"""

from __future__ import annotations

import argparse
import gzip
import json
import resource
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from keycensus.agent import HEADERS, signing_input  # noqa: E402
from keycensus.agent_server import ServerSettings, Store, check  # noqa: E402
from keycensus.analysis.policy import Policy  # noqa: E402
from keycensus.config import Config  # noqa: E402
from keycensus.exporters import cbom, html_report  # noqa: E402
from keycensus.model import (  # noqa: E402
    ALG_EC,
    ALG_RSA,
    KIND_CERTIFICATE,
    KIND_KEY,
    CryptoAsset,
    SourceResult,
    iso,
    utcnow,
)
from keycensus.scanner import finish  # noqa: E402
from keycensus.signing import keygen, load_private_key  # noqa: E402


def source(name: str, n: int, start: int) -> SourceResult:
    """n assets that look like a real estate: certificates near and far from expiry, RSA and EC keys."""
    now = utcnow()
    assets = []
    for i in range(start, start + n):
        if i % 3:
            assets.append(CryptoAsset(source=name, source_type="pem", kind=KIND_CERTIFICATE, name=f"host{i}.example",
                                      native_id=f"sha256:{i:064x}", algorithm=ALG_RSA if i % 2 else ALG_EC,
                                      key_size=2048 if i % 2 else 256, curve=None if i % 2 else "P-256",
                                      location=f"/etc/ssl/{i}.crt",
                                      created=now - timedelta(days=300), expires=now + timedelta(days=(i % 400) - 20),
                                      extra={"subject": f"CN=host{i}.example", "issuer": "CN=Example CA"}))  # fmt: skip
        else:
            assets.append(CryptoAsset(source=name, source_type="pkcs11", kind=KIND_KEY, name=f"key{i}",
                                      native_id=f"key-{i}", algorithm=ALG_RSA, key_size=2048 if i % 5 else 1024,
                                      key_type="private-key", location=f"token=t label=key{i}",
                                      created=now - timedelta(days=i % 900)))  # fmt: skip
    return SourceResult(name=name, type="pem", assets=assets)


def rss_mb() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", type=int, default=50)
    ap.add_argument("--assets", type=int, default=2000, help="per agent, split across two sources")
    ap.add_argument("--max-rebuild", type=float, default=120.0, help="seconds")
    ap.add_argument("--max-rss", type=float, default=3072.0, help="MB")
    args = ap.parse_args()

    d = Path(tempfile.mkdtemp(prefix="kc-scale-"))
    settings = ServerSettings(name="kc-scale", state=d / "server.db", max_result_bytes=256 * 1024 * 1024)
    store = Store(settings.state)
    key_path, pub_path = keygen(d / "agent")
    keys = load_private_key({"private_key_file": str(key_path)})
    pub = pub_path.read_bytes()

    started = time.perf_counter()
    accept_times = []
    total_bytes = 0
    for a in range(args.agents):
        name = f"zone{a:03d}"
        srcs = [f"{name}-tls", f"{name}-hsm"]
        store.add(name, pub, name, srcs, "scale")
        half = args.assets // 2
        results = [source(srcs[0], half, a * args.assets), source(srcs[1], args.assets - half, a * args.assets + half)]
        doc = {"format": "keycensus-agent-result/1", "server": settings.name, "agent": name, "seq": 1,
               "sent_at": iso(utcnow()), "keycensus": "scale", "config_sha256": None,
               "sources": [r.to_dict() for r in results]}  # fmt: skip
        body = json.dumps(doc, sort_keys=True, default=str).encode()
        raw = gzip.compress(body)
        total_bytes += len(raw)
        msg = signing_input(body)
        headers = {"KeyCensus-Agent": name, **{HEADERS[alg]: __import__("base64").b64encode(k.sign(msg)).decode()
                                               for alg, k in keys.keys.items()}}  # fmt: skip
        t0 = time.perf_counter()
        checked = check(store, settings, raw, headers)
        assert store.accept(name, checked["seq"], checked["sent_at"], checked["sources"], checked["_sha256"],
                            checked["_body"], {})  # fmt: skip
        accept_times.append(time.perf_counter() - t0)
    pushed = time.perf_counter() - started

    t0 = time.perf_counter()
    results = store.results(settings.stale_after)
    loaded = time.perf_counter() - t0
    config = Config(sources=[], base_dir=str(d))
    t1 = time.perf_counter()
    inv = finish(config, Policy.default(), results)
    graded = time.perf_counter() - t1
    t2 = time.perf_counter()
    html = html_report.render(inv)
    bom = json.dumps(cbom.build(inv))
    rendered = time.perf_counter() - t2
    rebuild = loaded + graded + rendered

    out = {
        "agents": args.agents,
        "assets": len(inv.assets),
        "findings": len(inv.findings),
        "result_mb_gzip_avg": round(total_bytes / args.agents / 1e6, 2),
        "accept_s_max": round(max(accept_times), 2),
        "push_all_s": round(pushed, 1),
        "rebuild_s": round(rebuild, 1),
        "rebuild_parts_s": {"load": round(loaded, 1), "policy": round(graded, 1), "report_cbom": round(rendered, 1)},
        "report_mb": round(len(html) / 1e6, 1),
        "cbom_mb": round(len(bom) / 1e6, 1),
        "db_mb": round(sum(p.stat().st_size for p in d.glob("server.db*")) / 1e6, 1),
        "peak_rss_mb": round(rss_mb()),
        "python": sys.version.split()[0],
    }
    print(json.dumps(out))
    failed = []
    if len(inv.assets) != args.agents * args.assets:
        failed.append(f"expected {args.agents * args.assets} assets, got {len(inv.assets)}")
    if rebuild > args.max_rebuild:
        failed.append(f"rebuild took {rebuild:.0f}s, over {args.max_rebuild:.0f}s")
    if out["peak_rss_mb"] > args.max_rss:
        failed.append(f"peak memory {out['peak_rss_mb']} MB, over {args.max_rss:.0f} MB")
    if failed:
        sys.exit("; ".join(failed))


if __name__ == "__main__":
    main()
