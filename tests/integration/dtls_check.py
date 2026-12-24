"""DTLS against live servers, run by CI: OpenSSL 4.1 (DTLS 1.3, with and without ML-KEM) and the system OpenSSL
3.0 (DTLS 1.2, and DTLS 1.0 with @SECLEVEL=0), each behind dtls_relay.py so every probe gets a fresh server.

1. `keycensus scan` with a `dtls` source: version, group, cipher, cookie, certificate and findings per server.
2. The same probes recorded with tcpdump, read back by the `capture` source, and by Zeek (TSV) when Docker is
   there: the passive view must agree with the active one.

Usage: dtls_check.py /path/to/openssl-4.1   (KEYCENSUS_SKIP_ZEEK=1 to skip Zeek on a machine without Docker)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from dtls_relay import DtlsRelay  # noqa: E402

from keycensus.analysis.policy import Policy, evaluate  # noqa: E402
from keycensus.collectors import build  # noqa: E402
from keycensus.config import SourceConfig  # noqa: E402

ZEEK = os.environ.get("ZEEK_IMAGE", "zeek/zeek:9.0.2")


def main() -> None:
    ossl41 = sys.argv[1]
    ossl30 = shutil.which("openssl")
    assert subprocess.run([ossl41, "version"], capture_output=True, text=True).stdout.startswith("OpenSSL 4.1")
    w = Path(tempfile.mkdtemp())
    subprocess.run([ossl30, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", w / "k.pem", "-out",
                    w / "c.pem", "-subj", "/CN=dtls.capture.test", "-days", "30"],
                   check=True, capture_output=True)  # fmt: skip
    cert, key = w / "c.pem", w / "k.pem"
    servers = {
        "hybrid": DtlsRelay(ossl41, cert, key, ["-dtls"]),
        "classical": DtlsRelay(ossl41, cert, key, ["-dtls", "-groups", "x25519:secp256r1"]),
        "dtls12": DtlsRelay(ossl30, cert, key, ["-dtls1_2"]),
        "dtls10": DtlsRelay(ossl30, cert, key, ["-dtls1", "-cipher", "AES128-SHA:@SECLEVEL=0"]),
    }
    ports = {name: r.port for name, r in servers.items()}
    flt = " or ".join(f"udp port {p}" for p in ports.values())
    tcpdump = subprocess.Popen(["sudo", "tcpdump", "-i", "lo", "-U", "-s", "0", "-w", str(w / "dtls.pcap"), flt],
                               stderr=subprocess.DEVNULL)  # fmt: skip
    time.sleep(2)
    cfg = w / "dtls.yml"
    eps = ", ".join(f"'127.0.0.1:{p}'" for p in ports.values())
    source = f"sources:\n  - name: udp\n    type: dtls\n    endpoints: [{eps}]\n    timeout: 2\n"
    cfg.write_text(source, encoding="utf-8")
    out = subprocess.run(["keycensus", "scan", "-c", str(cfg), "-o", str(w / "out"), "-f", "json"],
                         capture_output=True, text=True)  # fmt: skip
    print(out.stdout)
    time.sleep(1)
    subprocess.run(["sudo", "pkill", "-INT", "-x", "tcpdump"], check=False)
    tcpdump.wait(timeout=10)
    for r in servers.values():
        r.close()
    subprocess.run(["sudo", "chown", str(os.getuid()), str(w / "dtls.pcap")], check=False)

    inv = json.loads((w / "out" / "inventory.json").read_text(encoding="utf-8"))
    by = {a["native_id"]: a for a in inv["assets"]}
    rules = {(f["rule_id"], f["asset_name"]) for f in inv["findings"]}
    ep = {name: by[f"127.0.0.1:{p}/udp"] for name, p in ports.items()}
    assert (ep["hybrid"]["protocol_version"], ep["hybrid"]["key_exchange"]) == ("DTLSv1.3", "X25519MLKEM768"), ep
    assert ep["hybrid"]["extra"]["address_validation"] == "hrr"
    assert ("hybrid-key-exchange", ep["hybrid"]["name"]) in rules
    assert (ep["classical"]["protocol_version"], ep["classical"]["key_exchange"]) == ("DTLSv1.3", "x25519")
    assert ("quantum-vulnerable-key-exchange", ep["classical"]["name"]) in rules
    assert (ep["dtls12"]["protocol_version"], ep["dtls12"]["extra"]["address_validation"]) == ("DTLSv1.2", "hvr")
    assert ("tls13-not-offered", ep["dtls12"]["name"]) in rules
    assert ep["dtls10"]["weak_versions_accepted"] == ["DTLSv1.0"] and ep["dtls10"]["key_exchange"] == "RSA"
    assert {("tls-weak-protocol", ep["dtls10"]["name"]), ("tls-no-forward-secrecy", ep["dtls10"]["name"])} <= rules
    certs = [a for a in inv["assets"] if a["kind"] == "certificate"]
    assert {c["name"] for c in certs} == {"dtls.capture.test"} and len(certs) == 4, certs

    passive = {"pcap": w / "dtls.pcap"}
    if not os.environ.get("KEYCENSUS_SKIP_ZEEK"):
        (w / "zeek").mkdir()
        subprocess.run(["docker", "run", "--rm", "-v", f"{w}:/w", "-w", "/w/zeek", ZEEK, "zeek", "-C", "-r",
                        "/w/dtls.pcap"], check=True)  # fmt: skip
        print(textwrap.indent((w / "zeek" / "ssl.log").read_text(encoding="utf-8"), "  "))
        passive["zeek"] = w / "zeek"
    for label, path in passive.items():
        r = build(SourceConfig("span", "capture", {"paths": [str(path)]})).run()
        got = {a.native_id: a for a in r.assets if a.kind == "protocol"}
        print(label, {k: (a.protocol_version, a.key_exchange, a.extra["capture"]["versions"]) for k, a in got.items()})
        for name in ("hybrid", "classical", "dtls12"):
            a = got[f"127.0.0.1:{ports[name]}/udp"]
            assert a.protocol == "DTLS", (label, name, a)
        assert got[f"127.0.0.1:{ports['dtls12']}/udp"].protocol_version == "DTLSv1.2", label
        if label == "pcap":  # Zeek does not see inside DTLS 1.3 key shares; the pcap reader does
            assert "X25519MLKEM768" in got[f"127.0.0.1:{ports['hybrid']}/udp"].extra["key_exchange"]["seen"]
            assert got[f"127.0.0.1:{ports['dtls10']}/udp"].weak_versions_accepted == ["DTLSv1.0"]
        found = {f.rule_id for f in evaluate(r.assets, Policy.default())}
        assert "quantum-vulnerable-key-exchange" in found, (label, found)
    print("DTLS: live scan, pcap" + (" and Zeek" if "zeek" in passive else "") + " agree")


if __name__ == "__main__":
    main()
