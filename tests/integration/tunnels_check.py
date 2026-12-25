#!/usr/bin/env python3
"""VPN tunnels and plaintext protocols, recorded live and read back by the capture source.

Run as root (network namespaces): two namespaces joined by a veth pair; in them an OpenVPN client and server
(UDP with no control channel protection, UDP with tls-crypt, TCP), wireguard-go peers, Python's http.server
behind Basic auth and net-snmp's agent. tcpdump records it all, and the capture source must report what
OpenVPN's own log says was negotiated.

    sudo -E env PATH="$PATH" python tests/integration/tunnels_check.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from keycensus.analysis.policy import Policy, evaluate  # noqa: E402
from keycensus.collectors import build  # noqa: E402
from keycensus.config import SourceConfig  # noqa: E402

A, B = "kc1", "kc2"
SERVER = "10.77.0.2"


def sh(*cmd: str, ns: str | None = None, **kw) -> subprocess.CompletedProcess:
    full = (["ip", "netns", "exec", ns] if ns else []) + list(cmd)
    check = kw.pop("check", True)
    res = subprocess.run(full, capture_output=True, text=True, **kw)
    if check and res.returncode:
        sys.exit(f"{' '.join(full)} failed ({res.returncode}):\n{res.stdout}{res.stderr}")
    return res


def bg(*cmd: str, ns: str, log: Path) -> subprocess.Popen:
    return subprocess.Popen(["ip", "netns", "exec", ns, *cmd], stdout=log.open("w"), stderr=subprocess.STDOUT)


def setup(d: Path) -> None:
    for ns in (A, B):
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "set", "lo", "up", ns=ns)
    sh("ip", "link", "add", "kcva", "type", "veth", "peer", "name", "kcvb")
    sh("ip", "link", "set", "kcva", "netns", A)
    sh("ip", "link", "set", "kcvb", "netns", B)
    sh("ip", "addr", "add", "10.77.0.1/24", "dev", "kcva", ns=A)
    sh("ip", "addr", "add", f"{SERVER}/24", "dev", "kcvb", ns=B)
    sh("ip", "link", "set", "kcva", "up", ns=A)
    sh("ip", "link", "set", "kcvb", "up", ns=B)
    ssl = ["openssl", "req", "-nodes", "-days", "30", "-subj"]
    sh(*ssl, "/CN=kc-ca", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
       "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt")  # fmt: skip
    for cn, name, eku in (("vpn.kc.test", "server", "serverAuth"), ("alice", "client", "clientAuth")):
        sh(*ssl, f"/CN={cn}", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", f"{d}/{name}.key",
           "-out", f"{d}/{name}.csr")  # fmt: skip
        (d / f"{name}.ext").write_text(f"extendedKeyUsage={eku}\nkeyUsage=digitalSignature\n")
        sh("openssl", "x509", "-req", "-in", f"{d}/{name}.csr", "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key",
           "-CAcreateserial", "-days", "30", "-out", f"{d}/{name}.crt", "-extfile", f"{d}/{name}.ext")  # fmt: skip
    sh("openvpn", "--genkey", "secret", f"{d}/ta.key")


def openvpn_run(d: Path, name: str, proto: str, extra: str) -> str:
    """Connect once; return the key exchange OpenVPN's client log reports."""
    sp, cp = ("tcp-server", "tcp-client") if proto == "tcp" else ("udp", "udp")
    common = f"dev tun\nca {d}/ca.crt\n{extra}\nverb 3\n"
    (d / f"s-{name}.conf").write_text(f"port 1194\nproto {sp}\ncert {d}/server.crt\nkey {d}/server.key\ndh none\n"
                                      f"server 10.8.0.0 255.255.255.0\ntopology subnet\n{common}")  # fmt: skip
    (d / f"c-{name}.conf").write_text(f"client\nproto {cp}\nremote {SERVER} 1194\nnobind\ncert {d}/client.crt\n"
                                      f"key {d}/client.key\nremote-cert-tls server\n{common}")  # fmt: skip
    server = bg("openvpn", "--config", str(d / f"s-{name}.conf"), ns=B, log=d / f"s-{name}.log")
    time.sleep(1.5)
    client = bg("openvpn", "--config", str(d / f"c-{name}.conf"), ns=A, log=d / f"c-{name}.log")
    log = d / f"c-{name}.log"
    for _ in range(40):
        time.sleep(0.5)
        if "Initialization Sequence Completed" in log.read_text():
            break
    client.terminate()
    server.terminate()
    client.wait()
    server.wait()
    text = log.read_text()
    if "Initialization Sequence Completed" not in text:
        sys.exit(f"OpenVPN {name} did not connect:\n{text[-1500:]}")
    # OpenVPN prints the group as "peer temporary key: 253 bits X25519" or, built against a newer OpenSSL,
    # "key agreement: X25519"
    m = re.search(r"(?:peer temporary key: \d+ bits|key agreement:) (?:EC)?([\w-]+)", text)
    if not m:
        line = next((ln for ln in text.splitlines() if "Control Channel:" in ln), "(no Control Channel line)")
        sys.exit(f"OpenVPN {name}: no key exchange in its log:\n{line}")
    group = m.group(1).lower()
    return {"prime256v1": "secp256r1"}.get(group, group)


WG_KEYS = Path("/etc/wireguard")  # Ubuntu's AppArmor profile for wg reads keys from here, not from /tmp


def wireguard(d: Path) -> None:
    WG_KEYS.mkdir(mode=0o700, exist_ok=True)
    for ns, name in ((A, "wgkc1"), (B, "wgkc2")):
        # The kernel's WireGuard where there is one (GitHub's runners); wireguard-go otherwise. wireguard-go
        # refuses to start on a kernel that has WireGuard unless told to.
        if sh("ip", "link", "add", name, "type", "wireguard", ns=ns, check=False).returncode:
            env = {**os.environ, "WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD": "1"}
            sh("wireguard-go", name, ns=ns, env=env)
        key = sh("wg", "genkey").stdout
        (WG_KEYS / f"{name}.key").write_text(key)
        (WG_KEYS / f"{name}.key").chmod(0o600)
        (d / f"{name}.pub").write_text(sh("wg", "pubkey", input=key).stdout)
    sh("wg", "set", "wgkc1", "private-key", f"{WG_KEYS}/wgkc1.key", "listen-port", "51820", "peer",
       (d / "wgkc2.pub").read_text().strip(), "allowed-ips", "10.9.0.2/32",
       "endpoint", f"{SERVER}:51821", ns=A)  # fmt: skip
    sh("wg", "set", "wgkc2", "private-key", f"{WG_KEYS}/wgkc2.key", "listen-port", "51821", "peer",
       (d / "wgkc1.pub").read_text().strip(), "allowed-ips", "10.9.0.1/32", ns=B)  # fmt: skip
    for ns, name, ip in ((A, "wgkc1", "10.9.0.1/24"), (B, "wgkc2", "10.9.0.2/24")):
        sh("ip", "addr", "add", ip, "dev", name, ns=ns)
        sh("ip", "link", "set", name, "up", ns=ns)
    sh("python3", "-c", "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
       "[s.sendto(b'x', ('10.9.0.2', 9)) for _ in range(3)]", ns=A)  # fmt: skip
    for _ in range(20):
        time.sleep(0.5)
        if "latest handshake" in sh("wg", "show", "wgkc1", ns=A).stdout:
            return
    sys.exit("WireGuard: no handshake")


def plaintext(d: Path) -> None:
    http = bg("python3", "-m", "http.server", "80", "--bind", SERVER, "--directory", str(d), ns=B,
              log=d / "http.log")  # fmt: skip
    (d / "snmpd.conf").write_text(f"agentAddress udp:{SERVER}:161\nrocommunity public\n")
    snmp = bg("snmpd", "-f", "-C", "-c", str(d / "snmpd.conf"), "-Lo", ns=B, log=d / "snmpd.log")
    time.sleep(1.5)
    code = (f"import urllib.request, base64; r = urllib.request.Request('http://{SERVER}/'); "
            "r.add_header('Authorization', 'Basic ' + base64.b64encode(b'alice:s3cret').decode()); "
            "urllib.request.urlopen(r, timeout=5).read()")  # fmt: skip
    sh("python3", "-c", code, ns=A)
    sh("snmpget", "-v2c", "-c", "public", SERVER, "1.3.6.1.2.1.1.1.0", ns=A)
    http.terminate()
    snmp.terminate()


def main() -> None:
    d = Path(tempfile.mkdtemp(prefix="kc-tunnels-"))
    d.chmod(0o755)
    setup(d)
    pcap = d / "rec" / "tunnels.pcap"
    pcap.parent.mkdir()
    dump = bg("tcpdump", "-i", "kcvb", "-U", "-Z", "root", "-w", str(pcap), ns=B, log=d / "tcpdump.log")
    time.sleep(1.5)
    try:
        want = {
            "udp": openvpn_run(d, "udp", "udp", ""),
            "tls-crypt": openvpn_run(d, "crypt", "udp", f"tls-crypt {d}/ta.key"),
            "tcp": openvpn_run(d, "tcp", "tcp", ""),
        }
        wireguard(d)
        plaintext(d)
        time.sleep(1)
    finally:
        dump.terminate()
        dump.wait()
        subprocess.run(["pkill", "-f", "wireguard-go wgkc"], check=False)
        for name in ("wgkc1", "wgkc2"):
            (WG_KEYS / f"{name}.key").unlink(missing_ok=True)
        for ns in (A, B):
            subprocess.run(["ip", "netns", "del", ns], check=False)
    res = build(SourceConfig(name="wire", type="capture", options={"paths": [str(pcap.parent)]})).run()
    assert res.error is None, res.error
    by = {(a.protocol, a.name): a for a in res.assets if a.kind == "protocol"}
    udp, tcp = by[("OpenVPN", f"{SERVER}:1194/udp")], by[("OpenVPN", f"{SERVER}:1194")]
    assert udp.extra["openvpn"]["control_channel"] == {"none": 1, "tls-crypt": 1}, udp.extra
    assert (udp.key_exchange or "").lower() == want["udp"], (udp.key_exchange, want)
    assert (tcp.key_exchange or "").lower() == want["tcp"], (tcp.key_exchange, want)
    assert tcp.extra["openvpn"]["control_channel"] == {"none": 1}
    wg = by[("WireGuard", f"{SERVER}:51821/udp")]
    assert wg.key_exchange == "x25519" and wg.extra["capture"]["handshakes"] >= 1
    assert by[("HTTP", f"{SERVER}:80")].extra["cleartext"]["sessions_with_credentials"] == 1
    assert by[("SNMP", f"{SERVER}:161/udp")].protocol_version == "v2c"
    rules = {(f.rule_id, f.asset_name) for f in evaluate(res.assets, Policy.default())}
    assert ("cleartext-credentials", f"{SERVER}:80") in rules and (
        "cleartext-credentials",
        f"{SERVER}:161/udp",
    ) in rules
    assert ("quantum-vulnerable-key-exchange", f"{SERVER}:51821/udp") in rules
    print(f"tunnels: OpenVPN (udp, tls-crypt, tcp: {want}), WireGuard, HTTP and SNMP read from the live capture")


if __name__ == "__main__":
    main()
