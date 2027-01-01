"""The inventories behind docs/EXAMPLES.md, and the outputs the page shows.

    python docs/examples/build.py          # write the inventories and refresh the outputs in the page

The servers are made up: no scan of a real one is in this folder. The assets are written the way the collectors
write them, and everything after that is keycensus itself: the policy, the merge, the diff and the MCP server.
tests/test_examples.py runs every command on the page and fails when an output no longer matches.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from click.testing import CliRunner

from keycensus.analysis.policy import Policy
from keycensus.cli import main
from keycensus.collectors.crypto_libs import end_of_support, pq_support
from keycensus.config import Config
from keycensus.exporters import render_format
from keycensus.mcp_server import InventoryStore, Server
from keycensus.model import CryptoAsset, SourceResult
from keycensus.scanner import finish

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PAGE = HERE.parent / "EXAMPLES.md"
BLOCK = re.compile(r"(<!-- output: (.+?) -->\n```\w*\n)(.*?)(```\n)", re.S)
BEFORE, AFTER = datetime(2027, 1, 4, 9, tzinfo=UTC), datetime(2027, 1, 5, 9, tzinfo=UTC)


def website(host: str, group: str, offered: list[str]) -> CryptoAsset:
    return CryptoAsset(source="tls", source_type="tls", kind="protocol", name=f"{host}:443", native_id=f"{host}:443",
                       location=f"{host}:443", algorithm="unknown", protocol="TLS", protocol_version="TLSv1.3",
                       cipher_suites=["TLS_AES_128_GCM_SHA256"], key_exchange=group,
                       extra={"key_exchange": {"negotiated": group, "pq_supported": offered}})  # fmt: skip


def library(version: str, image: str, service: str | None, folder: str = "/opt/shop", env: dict | None = None,
            file: str = "/usr/lib/libcrypto.so.3") -> CryptoAsset:  # fmt: skip
    support, why = pq_support("OpenSSL", version)
    used = [{"service": service, "folder": folder, "files": []}] if service else []
    return CryptoAsset(source="images", source_type="crypto-libs", kind="library", name=f"OpenSSL {version}",
                       native_id=f"{version}|{image}|{file}", algorithm="OpenSSL", location=f"{image}:{file}",
                       extra={"library": "OpenSSL", "version": version, "file": file, "image": image,
                              "image_env": env or {}, "image_in_use": bool(service),
                              "containers": [service] if service else [], "compose": used, "pq_hybrid": support,
                              "pq_hybrid_why": why, "end_of_support": end_of_support("OpenSSL", version)})  # fmt: skip


def ssh_key(name: str, algorithm: str, size: int, curve: str | None = None) -> CryptoAsset:
    return CryptoAsset(source="keys", source_type="files", kind="key", name=name, native_id=name, algorithm=algorithm,
                       key_size=size, curve=curve, key_type="public-key", location="/root/.ssh/authorized_keys",
                       purposes=["sign"], created=datetime(2026, 1, 5, tzinfo=UTC))  # fmt: skip


def write(name: str, when: datetime, **sources: list[CryptoAsset]) -> None:
    results = [SourceResult(k, a[0].source_type, a) for k, a in sources.items()]
    inv = finish(Config(sources=[]), Policy.default(), results)
    inv.generated_at = when
    for a in inv.assets:
        a.last_observed = when
    (HERE / name).mkdir(exist_ok=True)
    (HERE / name / "inventory.json").write_text(render_format("json", inv) + "\n", encoding="utf-8")


def inventories() -> None:
    nginx = {"NGINX_VERSION": "1.27.5"}
    write("web-before", BEFORE, tls=[website("shop.example", "x25519", ["X25519Kyber768Draft00"])])
    write("web-after", AFTER, tls=[website("shop.example", "X25519MLKEM768", ["X25519MLKEM768"])])
    write("server1", BEFORE,
          images=[library("3.3.3", "shop-site:latest", "site", env=nginx),
                  library("3.3.3", "blog-site:latest", "blog", env=nginx),
                  library("3.0.19", "shop-api:latest", "api", env={"NODE_VERSION": "20.20.2"},
                          file="/usr/local/bin/node"),
                  library("3.3.3", "traefik:v3.3", None)],
          keys=[ssh_key("deploy@laptop", "Ed25519", 256), ssh_key("backup@nas", "RSA", 3072)])  # fmt: skip
    write("server2", BEFORE,
          images=[library("3.3.3", "shop-site:latest", "site", env=nginx),
                  library("1.1.1f", "docker.elastic.co/kibana/kibana:8.12.2", "kibana", "/opt/logs",
                          file="/usr/lib/x86_64-linux-gnu/libcrypto.so.1.1"),
                  library("3.0.11", "ankane/pgvector:latest", "db", env={"PG_MAJOR": "15"})],
          keys=[ssh_key("deploy@laptop", "Ed25519", 256)])  # fmt: skip


def ask(tool: str, arguments: str, inventory: Path) -> str:
    """One question over MCP, as an assistant asks it."""
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": tool, "arguments": json.loads(arguments)}}  # fmt: skip
    reply = Server(InventoryStore(inventory)).handle(msg)["result"]
    return json.dumps(json.loads(reply["content"][0]["text"]), indent=1)


def run(line: str, out: Path) -> str:
    """The output of one `keycensus ...` command, or of `mcp: TOOL ARGUMENTS`, with out/ kept out of the repository."""
    if line.startswith("mcp: "):
        tool, _, arguments = line.removeprefix("mcp: ").partition(" ")
        return ask(tool, arguments or "{}", out / "all" / "inventory.json")
    args = [str(out / a.removeprefix("out/")) if a.startswith("out/") else a for a in shlex.split(line)[1:]]
    r = CliRunner().invoke(main, args)
    if r.exit_code:
        raise SystemExit(f"{line}\n{r.output}")
    return r.stdout.replace(str(out), "out")


def page() -> str:
    """docs/EXAMPLES.md with each output block filled from its command. `| A..B` keeps the lines from A to B."""
    with tempfile.TemporaryDirectory() as tmp:

        def fill(m: re.Match) -> str:
            line, _, keep = m.group(2).partition(" | ")
            lines = run(line, Path(tmp)).splitlines()
            if keep:
                first, _, last = keep.partition("..")
                start = next(i for i, x in enumerate(lines) if first in x)
                lines = lines[start:]
                if last:
                    lines = lines[: next(i for i, x in enumerate(lines) if i and last in x) + 1]
            text = "\n".join(x.rstrip() for x in lines).strip("\n")
            return f"{m.group(1)}{text}\n{m.group(4)}"

        return BLOCK.sub(fill, PAGE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    import os

    os.chdir(REPO)
    inventories()
    PAGE.write_text(page(), encoding="utf-8")
    sys.stdout.write(f"wrote {PAGE.relative_to(REPO)}\n")
