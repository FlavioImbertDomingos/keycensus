#!/usr/bin/env python3
"""DNP3 from a live recording: three outstations run by github.com/cB-Sigma/dnp3 (tests/integration/dnp3sim),
one without Secure Authentication, one with SAv5 on HMAC-SHA-256 and AES-256 key wrap, one with HMAC-SHA-1,
AES-128 and aggressive mode, each read and operated by a master; the capture source must report each as
configured.

    python tests/integration/dnp3_check.py <folder with the pcap>
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from keycensus.analysis.policy import Policy, evaluate  # noqa: E402
from keycensus.collectors import build  # noqa: E402
from keycensus.config import SourceConfig  # noqa: E402


def check(folder: str) -> None:
    res = build(SourceConfig(name="scada", type="capture", options={"paths": [folder]})).run()
    assert res.error is None, res.error
    rtus = {a.name.rsplit(":", 1)[1]: a for a in res.assets if a.protocol == "DNP3"}
    assert set(rtus) == {"20000", "20001", "20002"}, sorted(a.name for a in res.assets)
    plain, sa, weak = (rtus[p].extra["dnp3"] for p in ("20000", "20001", "20002"))
    assert plain["secure_authentication"] is None and rtus["20000"].extra["cleartext"]["sessions_with_writes"] == 1
    assert sa["mac_algorithms"] == ["HMAC-SHA-256 truncated to 16 octets"], sa
    assert sa["key_wrap"] == ["AES-256 key wrap"] and not sa["aggressive_mode"] and not sa["weak"], sa
    assert weak["mac_algorithms"] == ["HMAC-SHA-1 truncated to 10 octets"], weak
    assert weak["key_wrap"] == ["AES-128 key wrap"] and weak["aggressive_mode"], weak
    rules = {(f.rule_id, f.asset_name.rsplit(":", 1)[1]) for f in evaluate(res.assets, Policy.default())}
    assert rules == {("cleartext-protocol", "20000"), ("dnp3-sa-weak-algorithm", "20002")}, rules
    print("dnp3: no SA, SAv5 HMAC-SHA-256 / AES-256, SAv5 HMAC-SHA-1 / AES-128 aggressive, read as configured")


if __name__ == "__main__":
    check(sys.argv[1])
