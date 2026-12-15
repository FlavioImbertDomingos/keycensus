"""Atalla payment HSMs: host-port commands, fleet MFK consistency, the AKB inventory and its reconciliation.

A small fake host port speaks the framing and the reply layouts the atalla-hsm-toolkit's mock uses. CI
also runs the collector against that mock itself (tests/integration/atalla_check.sh).
"""

import socket
import socketserver
import ssl
import threading

import pytest
import yaml

from keycensus import doctor
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.atalla import check_matches, parse_reply, response_code

from .conftest import make_cert, source

KEYS = {  # AKB -> (check digits under MFK A, under MFK B)
    "1PUNE000,AAAA,M1": "4F2A1C",
    "1MUNE000,BBBB,M2": "9B7E30",
    "1CUNE000,CCCC,M3": "11D0E5",
}


class FakeAtalla(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, mfk="08D7B4", pmfk="", serial="AT1K-000121", self_test="PASS", tls=None, opens=True):
        self.mfk, self.pmfk, self.serial, self.self_test, self.opens = mfk, pmfk, serial, self_test, opens
        self.tls = tls
        self.seen: list[str] = []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv: FakeAtalla = self.server
        sock = srv.tls.wrap_socket(self.request, server_side=True) if srv.tls else self.request
        buf = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return
            buf += chunk
            while b">" in buf:
                msg, _, buf = buf.partition(b">")
                fields = msg.decode().lstrip("<").rstrip("#").split("#")
                srv.seen.append("#".join(fields[:2]))
                sock.sendall(self.answer(srv, fields).encode())

    @staticmethod
    def answer(srv, f):
        cmd = f[0]
        if cmd == "9A" and f[1] == "ID":
            return f"<AA#ID#AT1000#1.40#{srv.serial}#>"
        if cmd == "9A" and f[1] == "KEY":
            return f"<AA#KEY#{srv.mfk}#{srv.pmfk}#>"
        if cmd == "9A" and f[1] == "CRYPTO":
            return f"<AA#CRYPTO#{srv.self_test}#>" if srv.self_test else "<00#0801#>"
        if cmd == "7E":
            if not srv.opens or f[1] not in KEYS:
                return "<00#0301#>"
            return f"<8E#{KEYS[f[1]]}#>"
        return "<00#0100#>"


@pytest.fixture
def fleet():
    units = [FakeAtalla(serial=f"AT1K-00012{i}") for i in range(3)]
    yield units
    for u in units:
        u.shutdown()
        u.server_close()


def _inventory(tmp_path, keys=None):
    keys = keys or [
        {"name": "zpk-visa-in", "akb": "1PUNE000,AAAA,M1", "check_digits": "4F2A1C", "owner": "issuing",
         "partner": "Visa"},
        {"name": "mak-switch", "akb": "1MUNE000,BBBB,M2", "check_digits": "9B7E", "owner": "switching"},
        {"name": "cvk-amex", "akb": "1CUNE000,CCCC,M3", "check_digits": "11D0E5", "algorithm": "AES-256"},
    ]  # fmt: skip
    p = tmp_path / "keys.yml"
    p.write_text(yaml.safe_dump(keys))
    return str(p)


def _src(units, **kw):
    hsms = [{"name": f"hsm-{i}", "host": "127.0.0.1", "port": u.port} for i, u in enumerate(units)]
    return source("auth-prod", "atalla", hsms=hsms, timeout=3, **kw)


def _rules(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def test_healthy_fleet_with_a_reconciled_inventory(fleet, tmp_path):
    res = build(_src(fleet, expect_mfk_check="08D7B4", key_inventory=_inventory(tmp_path))).run()
    assert res.error is None and res.status == "complete", (res.error, res.coverage.to_dict())
    mfks = [a for a in res.assets if a.native_id.endswith(":mfk")]
    assert len(mfks) == 3
    m = mfks[0]
    assert m.name == "MFK 08D7B4 on hsm-0" and m.algorithm == "3DES" and m.key_size == 168
    assert m.key_type == "secret-key" and m.hardware_backed and m.exportable is False
    assert m.extra["serial"] == "AT1K-000120" and m.extra["product"] == "AT1000" and m.extra["software"] == "1.40"
    assert m.extra["matches_ceremony"] is True and m.extra["self_test"] == "PASS" and "fleet_mismatch" not in m.extra

    keys = {a.name: a for a in res.assets if a.native_id.startswith("akb:")}
    zpk = keys["zpk-visa-in"]
    assert zpk.extra["usage"] == "PIN encryption key" and zpk.extra["akb_header"] == "1PUNE000"
    assert zpk.algorithm == "3DES" and zpk.key_size == 112 and "assumed" in zpk.extra["algorithm_source"]
    assert zpk.extra["partner"] == "Visa" and zpk.used_by == [{"type": "application", "id": "issuing"}]
    assert zpk.extra["reconcile"] == {f"hsm-{i}": {"status": "ok", "check_digits": "4F2A1C"} for i in range(3)}
    assert zpk.state == "active" and zpk.extra["not_reconciled"] == []
    assert keys["mak-switch"].extra["usage"] == "MAC key"  # 4 recorded digits match the first 4 of 6
    assert keys["cvk-amex"].algorithm == "AES" and keys["cvk-amex"].extra["algorithm_source"] == "inventory"
    assert "AKB" not in str(zpk.to_dict()).replace("akb_header", "").replace("akb:", "")  # no key block kept

    rules = {f.rule_id for f in evaluate(res.assets, Policy.default())}
    assert not rules & {"hsm-mfk-mismatch", "hsm-pending-mfk", "hsm-self-test-failed", "working-key-not-reconciled"}
    assert "key-software-backed" not in rules and "key-exportable" not in rules
    # read-only commands only
    assert {s.split("#")[0] for u in fleet for s in u.seen} == {"9A", "7E"}


def test_one_unit_on_the_wrong_mfk(fleet, tmp_path):
    fleet[2].mfk, fleet[2].opens = "C3D41F", False
    res = build(_src(fleet, expect_mfk_check="08D7B4", key_inventory=_inventory(tmp_path))).run()
    findings = evaluate(res.assets, Policy.default())
    mm = _rules(findings, "hsm-mfk-mismatch")
    odd = next(f for f in mm if "hsm-2" in f.detail.split(";")[0])
    assert odd.severity == "critical" and "different MFK from the rest of its fleet" in odd.title
    assert "hsm-0 (08D7B4)" in odd.detail
    assert len(mm) == 1  # only the odd unit: the other two agree with each other
    nr = _rules(findings, "working-key-not-reconciled")
    assert len(nr) == 3 and all("hsm-2: rejected" in f.detail for f in nr)
    assert next(a for a in res.assets if a.name == "zpk-visa-in").state == "unknown"


def test_two_units_that_disagree_are_both_flagged(fleet):
    fleet[1].mfk = "C3D41F"
    res = build(_src(fleet[:2])).run()
    mm = _rules(evaluate(res.assets, Policy.default()), "hsm-mfk-mismatch")
    assert len(mm) == 2  # one against one: no majority says which is right
    assert all(a.extra.get("fleet_majority_mfk") is None for a in res.assets if a.native_id.endswith(":mfk"))


def test_ceremony_mismatch_pending_mfk_and_failed_self_test(tmp_path):
    u = FakeAtalla(mfk="77AA01", pmfk="5E6F70", self_test="FAIL")
    try:
        res = build(_src([u], expect_mfk_check="08D7B4")).run()
    finally:
        u.shutdown()
        u.server_close()
    findings = evaluate(res.assets, Policy.default())
    mm = _rules(findings, "hsm-mfk-mismatch")
    assert len(mm) == 1 and "ceremony record says 08D7B4" in mm[0].detail
    pend = _rules(findings, "hsm-pending-mfk")
    assert len(pend) == 1 and "5E6F70" in pend[0].detail
    assert next(a for a in res.assets if a.native_id.endswith(":pmfk")).state == "pre-activation"
    assert len(_rules(findings, "hsm-self-test-failed")) == 1


def test_a_unit_that_does_not_answer_is_a_gap(fleet):
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()
    src = _src(fleet[:2])
    src.options["hsms"].append({"name": "dal-hsm-01", "host": "127.0.0.1", "port": port})
    res = build(src).run()
    assert res.status == "partial" and "hsms:dal-hsm-01" in res.coverage.gap_ids
    assert len([a for a in res.assets if a.native_id.endswith(":mfk")]) == 2
    assert "host port" in doctor.gap_fix("atalla", "hsms", "unavailable").action


def test_no_unit_answers_fails_the_source():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    res = build(source("x", "atalla", hsms=[f"127.0.0.1:{port}"], timeout=1)).run()
    assert res.error and "no HSM answered" in res.error


def test_tls_host_port_reports_its_certificate(tmp_path):
    key, cert = make_cert("atalla-phx-01.example.com")
    from cryptography.hazmat.primitives import serialization

    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    u = FakeAtalla(tls=ctx)
    try:
        res = build(_src([u], tls=True, verify_tls=False)).run()
    finally:
        u.shutdown()
        u.server_close()
    assert res.error is None, res.error
    c = next(a for a in res.assets if a.kind == "certificate")
    assert c.name == "atalla-phx-01.example.com" and c.extra["role"] == "host port server certificate"
    assert c.native_id == "AT1K-000121:hostport-cert"


def test_config_errors_and_helpers():
    with pytest.raises(ValueError, match=r"\[x\] hsms: list at least one HSM"):
        build(source("x", "atalla"))
    with pytest.raises(ValueError, match="mfk_algorithm must be 3DES or AES-256"):
        build(source("x", "atalla", hsms=["h:7000"], mfk_algorithm="DES"))
    assert build(source("x", "atalla", hsms=["10.0.0.5:7100", "atalla-02"])).hsms == [
        {"host": "10.0.0.5", "port": 7100},
        {"host": "atalla-02"},
    ]
    assert response_code("9A") == "AA" and response_code("7E") == "8E" and response_code("00") == "10"
    assert parse_reply("9A", "<AA#KEY#08D7B4##>") == ["KEY", "08D7B4", ""]
    with pytest.raises(Exception, match="error 0301"):
        parse_reply("7E", "<00#0301#>")
    assert (
        check_matches("08D7", "08D7B4") and not check_matches("08D", "08D7B4") and not check_matches("08D7B5", "08D7B4")
    )


def test_offline_refuses_it():
    from keycensus.config import Config
    from keycensus.offline import problems

    assert problems(Config(sources=[source("a", "atalla", hsms=["h"])])) == [
        "source a: type atalla talks to a server over the network"
    ]
