"""DNP3 in recorded traffic: Secure Authentication or not, and its algorithms."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.dnp3_wire import crc, fragments, frames, looks_like_dnp3, session

from . import dnp3frames as D
from .conftest import source
from .pcapwriter import connection, write_pcap

RTU_PLAIN, RTU_SA, RTU_WEAK = ("10.20.0.5", 20000), ("10.20.0.6", 20000), ("10.20.0.7", 20000)


def _scan(tmp_path, conversations):
    ips = []
    for n, (server, (m, o)) in enumerate(conversations):
        ips += connection(("10.20.0.100", 40000 + n), server, m, o, mss=64)  # small segments: frames split
    write_pcap(tmp_path / "scada.pcap", ips)
    res = build(source("scada", "capture", paths=[str(tmp_path)])).run()
    assert res.error is None
    return {a.name: a for a in res.assets if a.protocol == "DNP3"}


def test_crc_and_framing():
    assert crc(b"123456789") == (0xEA82).to_bytes(2, "little")  # CRC-16/DNP check value
    link_status = bytes.fromhex("056405c001000004e921")  # the link status request every stack sends
    assert looks_like_dnp3(link_status) and frames(link_status) == [b""]
    big = bytes(range(256)) * 2
    stream = D.request(0x02, big)  # one fragment over three segments
    assert fragments(stream) == [bytes([0xC0, 0x02]) + big]
    assert not looks_like_dnp3(b"\x05\x64\x05\xc0\x01\x00\x00\x04\x00\x00")  # bad CRC


def test_sessions():
    plain = session(*D.plain_conversation())
    assert plain["authenticated"] is False and plain["writes"] is True
    sa = session(*D.sa_conversation(4, 2, aggressive=True, key_change=4))
    assert sa["authenticated"] and sa["aggressive_mode"] and sa["mac"] == {4} and sa["key_wrap"] == {2}
    assert sa["key_change"] == {4}


def test_outstations_in_a_capture(tmp_path):
    rtus = _scan(tmp_path, [
        (RTU_PLAIN, D.plain_conversation()),
        (RTU_PLAIN, D.plain_conversation()),
        (RTU_SA, D.sa_conversation(4, 2)),
        (RTU_WEAK, D.sa_conversation(2, 1, aggressive=True, key_change=3)),
    ])  # fmt: skip
    plain, sa, weak = rtus["10.20.0.5:20000"], rtus["10.20.0.6:20000"], rtus["10.20.0.7:20000"]
    assert plain.extra["dnp3"]["secure_authentication"] is None
    assert plain.extra["cleartext"]["sessions_in_clear"] == 2 and plain.extra["cleartext"]["sessions_with_writes"] == 2
    assert sa.protocol_version == "SAv5" and "cleartext" not in sa.extra
    assert sa.extra["dnp3"]["mac_algorithms"] == ["HMAC-SHA-256 truncated to 16 octets"]
    assert sa.extra["dnp3"]["key_wrap"] == ["AES-256 key wrap"] and not sa.extra["dnp3"]["weak"]
    w = weak.extra["dnp3"]
    assert w["aggressive_mode"] and w["update_key_change_methods"] == ["AES-128 / HMAC-SHA-1"]
    assert w["weak"] == ["HMAC-SHA-1 truncated to 10 octets", "AES-128 / HMAC-SHA-1"]
    found = {(f.rule_id, f.asset_name): f for f in evaluate(list(rtus.values()), Policy.default())}
    assert set(found) == {("cleartext-protocol", "10.20.0.5:20000"), ("dnp3-sa-weak-algorithm", "10.20.0.7:20000")}
    f = found[("cleartext-protocol", "10.20.0.5:20000")]
    assert f.title == "DNP3 without Secure Authentication on 10.20.0.5:20000"
    assert "wrote to the device" in f.detail and "IEC 62351-5" in f.remediation and "IEC-62443-3-3" in f.controls
    assert found[("dnp3-sa-weak-algorithm", "10.20.0.7:20000")].severity == "medium"


def test_mixed_outstation_and_tls_ports(tmp_path):
    rtus = _scan(tmp_path, [(RTU_SA, D.sa_conversation(6, 2)), (RTU_SA, D.plain_conversation())])
    d = rtus["10.20.0.6:20000"].extra["dnp3"]
    assert (d["sessions_authenticated"], d["sessions_unauthenticated"]) == (1, 1)
    assert d["mac_algorithms"] == ["AES-GMAC"]
    rules = Counter(f.rule_id for f in evaluate(list(rtus.values()), Policy.default()))
    assert rules == {"cleartext-protocol": 1}  # the session that skipped SA is the finding


def test_a_live_recording(tmp_path):
    """Recorded with tcpdump from tests/integration/dnp3sim (github.com/cB-Sigma/dnp3) on loopback."""
    import shutil

    from .integration.dnp3_check import check

    shutil.copy(Path(__file__).parent / "fixtures" / "capture" / "dnp3-sav5.pcap.gz", tmp_path)
    check(str(tmp_path))
