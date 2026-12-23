"""The OPC UA probe, the `opcua` source, the `network` collector's `opcua` ports, and their findings.

A fake server in this file speaks enough UA TCP to answer HEL, OPN and GetEndpoints, and can split its answer
into chunks or refuse with an ERR message. The last tests run the probe against a real OPC UA server (the
asyncua package's), with deprecated policies and without, when asyncua is installed.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import threading
import time
from datetime import date

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from keycensus.analysis import cnsa, strength
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build, opcua_probe
from keycensus.exporters import cbom
from keycensus.model import Inventory, SourceResult, utcnow

from .conftest import source

P = opcua_probe
NS = P.NS


def _cert(key=None) -> bytes:
    key = key or rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "plc-gw")])
    now = utcnow()
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(7).not_valid_before(now).not_valid_after(now.replace(year=now.year + 5))
         .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier("urn:plant:plc-gw")]), False)
         .sign(key, hashes.SHA256()))  # fmt: skip
    return c.public_bytes(serialization.Encoding.DER)


def _s(v: str | None) -> bytes:
    return P._str(v)


def _bs(b: bytes | None) -> bytes:
    return struct.pack("<i", -1) if b is None else struct.pack("<i", len(b)) + b


def _response_header() -> bytes:
    return struct.pack("<qII", 0, 2, 0) + b"\x00" + struct.pack("<i", -1) + b"\x00\x00\x00"


def endpoints_body(endpoints: list[tuple[str, str, int, list[tuple[int, str]]]], cert: bytes | None) -> bytes:
    """GetEndpointsResponse: (mode, policy, level, [(token type, token policy)]) per endpoint."""
    modes = {"None": 1, "Sign": 2, "SignAndEncrypt": 3}
    out = P._node(431) + _response_header() + struct.pack("<i", len(endpoints))
    for mode, policy, level, tokens in endpoints:
        out += _s("opc.tcp://plc-gw:4840") + _s("urn:plant:plc-gw") + _s("urn:vendor:gateway")
        out += b"\x02" + _s("Plant gateway") + struct.pack("<i", 0) + _s(None) + _s(None) + struct.pack("<i", -1)
        out += _bs(cert) + struct.pack("<i", modes[mode]) + _s(NS + policy)
        out += struct.pack("<i", len(tokens))
        for i, (t, tp) in enumerate(tokens):
            out += _s(f"p{i}") + struct.pack("<i", t) + _s(None) + _s(None) + _s(NS + tp if tp else None)
        out += _s("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary") + bytes([level])
    return out


WEAK = [("None", "None", 0, [(0, ""), (1, "")]),
        ("SignAndEncrypt", "Basic128Rsa15", 1, [(1, "Basic128Rsa15")]),
        ("Sign", "Basic256", 5, [(0, "")]),
        ("SignAndEncrypt", "Basic256Sha256", 60, [(1, "")])]  # fmt: skip
STRONG = [("SignAndEncrypt", "Aes256_Sha256_RsaPss", 80, [(1, "")]),
          ("SignAndEncrypt", "ECC_nistP384", 90, [(2, "")])]  # fmt: skip


class FakeServer:
    """One connection at a time: ACK, OPN, then the GetEndpoints body, in `chunks` pieces."""

    def __init__(self, body: bytes, chunks: int = 1, error: int | None = None, garbage: bool = False):
        self.body, self.chunks, self.error, self.garbage = body, chunks, error, garbage
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.seen: list[bytes] = []
        threading.Thread(target=self.run, daemon=True).start()

    def _read(self, c: socket.socket) -> bytes:
        head = P._recv_exact(c, 8)
        body = P._recv_exact(c, struct.unpack("<I", head[4:])[0] - 8)
        self.seen.append(head[:4])
        return body

    def run(self) -> None:
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                try:
                    self._read(c)
                    if self.garbage:
                        c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                        continue
                    if self.error is not None:
                        c.sendall(P._frame(b"ERR", struct.pack("<I", self.error) + _s("Bad endpoint")))
                        continue
                    c.sendall(P._frame(b"ACK", struct.pack("<IIIII", 0, 65536, 65536, 0, 0)))
                    self._read(c)
                    opn = (struct.pack("<I", 9) + _s(P.POLICY_NONE) + struct.pack("<ii", -1, -1)
                           + struct.pack("<II", 1, 1) + P._node(449) + _response_header()
                           + struct.pack("<IIIqI", 0, 9, 4, 0, 600000) + _bs(b""))  # fmt: skip
                    c.sendall(P._frame(b"OPN", opn))
                    self._read(c)
                    step = -(-len(self.body) // self.chunks)
                    pieces = [self.body[i : i + step] for i in range(0, len(self.body), step)]
                    for n, piece in enumerate(pieces):
                        kind = b"MSGF" if n == len(pieces) - 1 else b"MSGC"
                        payload = struct.pack("<IIII", 9, 4, 2 + n, 2) + piece
                        c.sendall(kind + struct.pack("<I", len(payload) + 8) + payload)
                    self._read(c)  # CLO
                except (OSError, ValueError):
                    pass


def _findings(assets, today=date(2026, 12, 22), pack="default"):
    return {f.rule_id: f for f in evaluate(assets, Policy.load(pack), today=today)}


# ---- the probe ---------------------------------------------------------------------------------------------


def test_reads_every_endpoint_and_closes_the_channel():
    srv = FakeServer(endpoints_body(WEAK, _cert()))
    info = P.probe("127.0.0.1", srv.port, 2)
    assert [(e.security_mode, e.security_policy, e.security_level) for e in info.endpoints] == [
        ("None", "None", 0), ("SignAndEncrypt", "Basic128Rsa15", 1), ("Sign", "Basic256", 5),
        ("SignAndEncrypt", "Basic256Sha256", 60)]  # fmt: skip
    assert info.application_uri == "urn:plant:plc-gw" and info.application_name == "Plant gateway"
    assert (
        info.endpoints[0].user_tokens[1].type == "UserName" and info.endpoints[0].user_tokens[1].security_policy == ""
    )
    assert info.best().security_policy == "Basic256Sha256" and info.key_exchange() == "rsa-oaep-sha1"
    time.sleep(0.05)
    assert srv.seen == [b"HELF", b"OPNF", b"MSGF", b"CLOF"]


def test_a_response_in_chunks_is_put_back_together():
    srv = FakeServer(endpoints_body(STRONG, _cert(ec.generate_private_key(ec.SECP384R1()))), chunks=3)
    info = P.probe("127.0.0.1", srv.port, 2)
    assert [e.security_policy for e in info.endpoints] == ["Aes256_Sha256_RsaPss", "ECC_nistP384"]
    assert info.key_exchange() == "ecdh-p384"


def test_an_err_message_and_a_non_opcua_port_are_errors():
    with pytest.raises(P.OpcUaError, match="0x80ad0000.*Bad endpoint"):
        P.probe("127.0.0.1", FakeServer(b"", error=0x80AD0000).port, 2)
    with pytest.raises(P.OpcUaError, match="not an OPC UA server|bad message size"):
        P.probe("127.0.0.1", FakeServer(b"", garbage=True).port, 2)


def test_a_server_with_only_none_has_no_key_exchange():
    info = P.parse_endpoints(endpoints_body([("None", "None", 0, [(0, "")])], None))
    assert info.best() is None and info.key_exchange() is None


# ---- the source and the network collector -------------------------------------------------------------------


def test_source_makes_a_protocol_asset_and_one_certificate():
    srv = FakeServer(endpoints_body(WEAK, _cert()))
    assets = build(source("plant", "opcua", endpoints=[f"opc.tcp://127.0.0.1:{srv.port}/UA/Server"])).collect()
    proto, cert = assets
    assert proto.protocol == "OPC UA" and proto.name == f"127.0.0.1:{srv.port}"
    assert proto.cipher_suites == [
        "None",
        "Basic128Rsa15 SignAndEncrypt",
        "Basic256 Sign",
        "Basic256Sha256 SignAndEncrypt",
    ]
    o = proto.extra["opcua"]
    assert (
        o["no_security"]
        and o["anonymous_without_security"]
        and o["deprecated_policies"] == ["Basic128Rsa15", "Basic256"]
    )
    assert o["cleartext_sign_in"] == ["UserName"] and o["sign_only"] == ["Basic256"]
    assert o["best"] == "Basic256Sha256 SignAndEncrypt"
    assert (
        cert.kind == "certificate" and cert.algorithm == "RSA" and cert.extra["application_uri"] == "urn:plant:plc-gw"
    )


def test_an_unreachable_server_is_recorded_not_dropped():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    (a,) = build(source("plant", "opcua", endpoints=[f"127.0.0.1:{port}"], timeout=1)).collect()
    assert a.state == "unknown" and "error" in a.extra


def test_network_probes_opcua_ports():
    srv = FakeServer(endpoints_body(STRONG, _cert()))
    col = build(source("net", "network", cidrs=["127.0.0.1"], ports={srv.port: "opcua"}, timeout=2))
    proto, cert = col.collect()
    assert (
        proto.protocol == "OPC UA" and proto.extra["discovered_by"] == "network" and proto.extra["service"] == "opcua"
    )
    assert cert.extra["service"] == "opcua"


# ---- findings ----------------------------------------------------------------------------------------------


def _proto(endpoints, cert=None):
    srv = FakeServer(endpoints_body(endpoints, cert or _cert()))
    return build(source("plant", "opcua", endpoints=[f"127.0.0.1:{srv.port}"])).collect()


def test_findings_for_a_weak_server():
    found = _findings(_proto(WEAK))
    assert found["opcua-no-security"].severity == "high" and "no sign-in" in found["opcua-no-security"].title
    assert found["opcua-deprecated-policy"].title.endswith("Basic128Rsa15, Basic256")
    assert "user names and passwords" in found["opcua-cleartext-sign-in"].title
    assert "IEC-62443-3-3" in found["opcua-no-security"].controls
    kex = found["quantum-vulnerable-key-exchange"]
    assert "rsa-oaep-sha1" in kex.title and "no post-quantum security policy" in kex.remediation


def test_a_strong_server_gets_only_the_quantum_finding():
    found = _findings(_proto(STRONG))
    assert not {r for r in found if r.startswith("opcua-")}
    assert "ecdh-p384" in found["quantum-vulnerable-key-exchange"].title
    assert strength.key_exchange_class("ecdh-p384")[0] == strength.QUANTUM_VULNERABLE


def test_an_encrypted_password_on_a_none_endpoint_is_not_cleartext():
    found = _findings(_proto([("None", "None", 0, [(1, "Basic256Sha256")]),
                              ("SignAndEncrypt", "Basic256Sha256", 60, [(1, "")])]))  # fmt: skip
    assert "opcua-no-security" in found and "opcua-cleartext-sign-in" not in found
    assert "no sign-in" not in found["opcua-no-security"].title


def test_cnsa_and_cbom():
    p384 = _proto(STRONG)[0]
    rsa_only = _proto([("SignAndEncrypt", "Aes256_Sha256_RsaPss", 80, [(1, "")])])[0]
    assert cnsa.status(p384)[0] == cnsa.CNSA1 and cnsa.status(rsa_only)[0] == cnsa.NOT
    inv = Inventory(generated_at=utcnow(), sources=[SourceResult(name="plant", type="opcua", assets=[p384])])
    comp = next(c for c in cbom.build(inv)["components"] if c["name"] == p384.name)
    assert comp["cryptoProperties"]["protocolProperties"]["type"] == "other"


# ---- a real server ------------------------------------------------------------------------------------------


def _asyncua_server(tmp_path, policies) -> int:
    asyncua = pytest.importorskip("asyncua")
    from asyncua import ua  # noqa: F401
    from asyncua.crypto.cert_gen import setup_self_signed_certificate
    from cryptography.x509.oid import ExtendedKeyUsageOID

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    ready = threading.Event()

    async def main():
        server = asyncua.Server()
        await server.init()
        server.set_endpoint(f"opc.tcp://127.0.0.1:{port}/")
        key, cert = tmp_path / "key.pem", tmp_path / "cert.der"
        usage = [ExtendedKeyUsageOID.SERVER_AUTH]
        await setup_self_signed_certificate(key, cert, "urn:keycensus:test", "localhost", usage,
                                            {"organizationName": "KeyCensus"})  # fmt: skip
        server.set_security_policy(policies)
        await server.load_certificate(str(cert))
        await server.load_private_key(str(key))
        async with server:
            ready.set()
            while True:
                await asyncio.sleep(0.2)

    threading.Thread(target=lambda: asyncio.run(main()), daemon=True).start()
    assert ready.wait(30)
    return port


def test_against_a_real_server_with_deprecated_policies(tmp_path):
    ua = pytest.importorskip("asyncua").ua
    port = _asyncua_server(tmp_path, [ua.SecurityPolicyType.NoSecurity,
                                      ua.SecurityPolicyType.Basic128Rsa15_SignAndEncrypt,
                                      ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])  # fmt: skip
    assets = build(source("plant", "opcua", endpoints=[f"127.0.0.1:{port}"])).collect()
    assert [a.kind for a in assets] == ["protocol", "certificate"]
    assert set(assets[0].cipher_suites) == {"None", "Basic128Rsa15 SignAndEncrypt", "Basic256Sha256 SignAndEncrypt"}
    found = _findings(assets)
    assert {"opcua-no-security", "opcua-deprecated-policy", "quantum-vulnerable-key-exchange"} <= set(found)


def test_against_a_real_server_with_current_policies(tmp_path):
    ua = pytest.importorskip("asyncua").ua
    port = _asyncua_server(tmp_path, [ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
                                      ua.SecurityPolicyType.Aes256Sha256RsaPss_SignAndEncrypt])  # fmt: skip
    (proto, _cert_asset) = build(source("plant", "opcua", endpoints=[f"127.0.0.1:{port}"])).collect()
    assert (
        proto.key_exchange == "rsa-oaep-sha256"
        and proto.extra["opcua"]["best"] == "Aes256_Sha256_RsaPss SignAndEncrypt"
    )
    assert not {r for r in _findings([proto]) if r.startswith("opcua-")}
