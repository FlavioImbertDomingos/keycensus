"""CPE 2.3 names from SSH banners, HTTP Server headers, device versions and OPC UA product URIs, and where they
end up: extra.cpe on the asset and the component's cpe in the CBOM."""

from __future__ import annotations

import datetime as dt
import http.server
import json
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keycensus.analysis import cpe
from keycensus.collectors import build
from keycensus.exporters import cbom
from keycensus.model import Inventory, utcnow

from .conftest import source
from .pcapwriter import connection, write_pcap
from .test_capture import _kexinit


@pytest.mark.parametrize(
    ("banner", "names"),
    [
        ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
         ["cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"]),
        ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
         ["cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*", "cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"]),
        ("SSH-2.0-OpenSSH_10.0", ["cpe:2.3:a:openbsd:openssh:10.0:*:*:*:*:*:*:*"]),
        ("SSH-2.0-OpenSSH_8.8 FreeBSD-20211221",
         ["cpe:2.3:a:openbsd:openssh:8.8:*:*:*:*:*:*:*", "cpe:2.3:o:freebsd:freebsd:*:*:*:*:*:*:*:*"]),
        ("SSH-2.0-dropbear_2022.83", ["cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*"]),
        ("SSH-2.0-libssh_0.10.6", ["cpe:2.3:a:libssh:libssh:0.10.6:*:*:*:*:*:*:*"]),
        ("SSH-2.0-paramiko_3.4.0", ["cpe:2.3:a:paramiko:paramiko:3.4.0:*:*:*:*:*:*:*"]),
        ("SSH-2.0-Cisco-1.25", ["cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*"]),
        ("SSH-2.0-ROSSSH", ["cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*"]),
        ("SSH-2.0-SomethingNobodyKnows_1.0", []),
        ("not a banner", []),
    ],
)  # fmt: skip
def test_ssh_banners(banner, names):
    assert [h["cpe"] for h in cpe.from_ssh_banner(banner)] == names


@pytest.mark.parametrize(
    ("header", "names"),
    [
        ("nginx/1.27.3", ["cpe:2.3:a:f5:nginx:1.27.3:*:*:*:*:*:*:*"]),
        ("nginx/1.24.0 (Ubuntu)",
         ["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"]),
        ("Apache/2.4.62 (Debian)",
         ["cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*", "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"]),
        ("Microsoft-IIS/10.0", ["cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"]),
        ("openresty/1.25.3.2", ["cpe:2.3:a:openresty:openresty:1.25.3.2:*:*:*:*:*:*:*"]),
        ("Caddy", ["cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*"]),
        ("Jetty(12.0.14)", ["cpe:2.3:a:eclipse:jetty:12.0.14:*:*:*:*:*:*:*"]),
        ("Kestrel", ["cpe:2.3:a:microsoft:asp.net_core:*:*:*:*:*:*:*:*"]),
        ("cloudflare", []),
        ("nginx", ["cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"]),  # server_tokens off: nginx, version unknown
        ("Apache-Coyote/1.1", []),  # Tomcat's connector, not Apache httpd
    ],
)  # fmt: skip
def test_http_server_headers(header, names):
    assert [h["cpe"] for h in cpe.from_http_server(header)] == names


def test_devices_ot_and_escaping():
    assert cpe.netscaler("NetScaler NS13.0: Build 92.21.nc, Date: Aug 9 2023") == [
        {"cpe": "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.0-92.21:*:*:*:*:*:*:*",
         "from": "nitro nsversion", "product": "NetScaler 13.0 build 92.21"}]  # fmt: skip
    assert cpe.netscaler("garbage") == [] and cpe.f5_bigip(None) == []
    assert cpe.opcua("http://open62541.org")[0]["cpe"] == "cpe:2.3:a:open62541:open62541:*:*:*:*:*:*:*:*"
    assert cpe.opcua("urn:Kepware.KEPServerEX.V6")[0]["cpe"].startswith("cpe:2.3:a:ptc:kepware_kepserverex:")
    assert cpe.opcua("urn:freeopcua.github.io:python:server") == []
    assert cpe.name("a", "Some Vendor", "prod:uct", "1.0") == "cpe:2.3:a:some_vendor:prod\\:uct:1.0:*:*:*:*:*:*:*"


def test_an_ssh_server_seen_in_a_capture_gets_its_cpe_in_the_cbom(tmp_path, cdx_validator):
    client = b"SSH-2.0-OpenSSH_9.9\r\n" + _kexinit(
        ["curve25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"], ["hmac-sha2-256"]
    )
    server = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n" + _kexinit(
        ["curve25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"], ["hmac-sha2-256"])  # fmt: skip
    path = write_pcap(tmp_path / "ssh.pcap", connection(("10.0.0.5", 50100), ("10.0.0.30", 22), client, server))
    r = build(source("span", "capture", paths=[str(path)])).run()
    ep = next(a for a in r.assets if a.protocol == "SSH")
    assert ep.extra["cpe"] == ["cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
                               "cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"]  # fmt: skip
    assert ep.extra["cpe_evidence"][0] == {"cpe": ep.extra["cpe"][0], "from": "ssh banner", "product": "OpenSSH 9.2p1"}
    bom = json.loads(cbom.render(Inventory(generated_at=utcnow(), sources=[r]), "1.6"))
    cdx_validator.validate(bom)
    comp = next(c for c in bom["components"] if c["bom-ref"] == ep.id)
    assert comp["cpe"] == ep.extra["cpe"][0]
    assert [p["value"] for p in comp["properties"] if p["name"] == "keycensus:cpe"] == ep.extra["cpe"]


@pytest.fixture
def https_server(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    nm = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "web.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))  # fmt: skip
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))  # fmt: skip

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version, sys_version = "nginx/1.27.3", ""
        seen: list[str] = []

        def do_HEAD(self):  # noqa: N802
            Handler.seen.append(f"{self.command} {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1], Handler.seen
    httpd.shutdown()


def test_tls_probe_http_reads_the_server_header(https_server):
    port, seen = https_server
    r = build(source("web", "tls", endpoints=[f"127.0.0.1:{port}"], probe_http=True, probe_legacy=False)).run()
    ep = next(a for a in r.assets if a.kind == "protocol")
    assert ep.extra["http_server"] == "nginx/1.27.3"
    assert ep.extra["cpe"] == ["cpe:2.3:a:f5:nginx:1.27.3:*:*:*:*:*:*:*"]
    assert seen == ["HEAD /"]  # one request, and only a HEAD
    quiet = build(source("web", "tls", endpoints=[f"127.0.0.1:{port}"], probe_legacy=False)).run()
    assert "http_server" not in next(a for a in quiet.assets if a.kind == "protocol").extra and len(seen) == 1
