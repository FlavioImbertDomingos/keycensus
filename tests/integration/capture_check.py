"""Check what the `capture` source finds in the traffic capture_check.sh recorded, and in Zeek's logs of it.

Each server's configuration is known, so each expectation is exact where the traffic decides it: the TLS
version, whether the certificate could be seen, the cipher suite, the SSH banner. The key exchange group
depends on the OpenSSL that ran the clients, so it is checked against the groups that OpenSSL can offer.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.config import SourceConfig

CLASSICAL = {"x25519", "secp256r1", "secp384r1"}
ANY_GROUP = CLASSICAL | {"X25519MLKEM768", "SecP256r1MLKEM768"}


def scan(path: Path):
    r = build(SourceConfig(name="span", type="capture", options={"paths": [str(path)]})).run()
    assert r.coverage.to_dict()["scopes"]["files"]["gaps"] == [], r.coverage.to_dict()
    return r, {a.native_id: a for a in r.assets}


def check(where: str, path: Path, zeek: bool, legacy: bool) -> list[str]:
    r, by = scan(path)
    lines = [f"{where}: {len(r.assets)} assets"]
    t13 = by["127.0.0.1:4433"]
    assert t13.protocol == "TLS" and t13.protocol_version == "TLSv1.3", t13
    assert t13.key_exchange in ANY_GROUP, t13.key_exchange
    assert t13.extra["capture"]["sessions"] == 2, t13.extra["capture"]
    if not zeek:
        assert "secp384r1" in t13.extra["capture"]["key_exchange"], t13.extra["capture"]  # the second client's pick
        assert t13.extra["capture"]["server_names"] == ["capture.test"]
    t12 = by["127.0.0.1:4434"]
    assert t12.protocol_version == "TLSv1.2" and t12.cipher_suites == ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"], t12
    certs = [a for a in r.assets if a.kind == "certificate"]
    assert any(c.name == "capture.test" and "127.0.0.1:4434" in c.extra["served_by"] for c in certs), certs
    cert = next(c for c in certs if c.name == "capture.test")
    assert cert.algorithm == "RSA" and cert.key_size == 2048, cert
    findings = {(f.rule_id, f.asset_name) for f in evaluate(r.assets, Policy.default())}
    assert ("quantum-vulnerable", "capture.test") in findings, findings
    if legacy:
        old = by["127.0.0.1:4435"]
        assert old.weak_versions_accepted == ["TLSv1"] and old.cipher_suites == ["TLS_RSA_WITH_AES_128_CBC_SHA"], old
        assert {("tls-weak-protocol", "127.0.0.1:4435"), ("tls-no-forward-secrecy", "127.0.0.1:4435")} <= findings
    ssh = by["127.0.0.1:2222"]
    assert ssh.protocol == "SSH" and ssh.extra["banner"].startswith("SSH-2.0-OpenSSH_"), ssh
    assert ssh.key_exchange and ("sntrup761" in ssh.key_exchange or "mlkem768" in ssh.key_exchange
                                 or ssh.key_exchange.startswith("curve25519")), ssh.key_exchange  # fmt: skip
    quic = by.get("127.0.0.1:4443/udp")
    if not zeek:
        assert quic is not None and quic.protocol == "QUIC" and quic.key_exchange in ANY_GROUP, quic
        assert quic.extra["capture"]["server_names"] == ["h3.capture.test"]
    for a in sorted(r.assets, key=lambda a: a.native_id):
        if a.kind == "protocol":
            lines.append(f"  {a.native_id:22} {a.protocol:5} {a.protocol_version or '':8} {a.key_exchange or ''} "
                         f"{' '.join(a.cipher_suites)}")  # fmt: skip
        else:
            lines.append(
                f"  certificate {a.name} {a.algorithm}-{a.key_size} served by {', '.join(a.extra['served_by'])}"
            )
    return lines


def main() -> None:
    w = Path(sys.argv[1])
    legacy = (w / "legacy-ok").exists()
    out = check("pcap", w / "real.pcap", zeek=False, legacy=legacy)
    if not os.environ.get("KEYCENSUS_SKIP_ZEEK"):  # only for a run on a machine without Docker
        out += check("Zeek TSV", w / "zeek-tsv", zeek=True, legacy=legacy)
        out += check("Zeek JSON", w / "zeek-json", zeek=True, legacy=legacy)
    # and once through the command line, the way a user runs it
    (w / "capture.yml").write_text(
        textwrap.dedent(f"""\
        sources:
          - name: span
            type: capture
            paths: [{w / "real.pcap"}, {w / "zeek-json"}]
        """)
    )
    subprocess.run(["keycensus", "scan", "-c", str(w / "capture.yml"), "-o", str(w / "out"), "-f", "sarif"],
                   check=True)  # fmt: skip
    assert (w / "out" / "keycensus.sarif").exists()
    print("\n".join(out))
    print("legacy TLS 1.0 server:", "checked" if legacy else "this OpenSSL refuses TLS 1.0, not checked")


if __name__ == "__main__":
    main()
