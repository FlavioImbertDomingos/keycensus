"""Episode 22: what's new in 0.39.0 (DNP3 Secure Authentication in captures)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "22"
VERSION = "0.39.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "DNP3 Secure Authentication, read from recorded traffic.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. DNP3 is the protocol most North American utilities use to
             reach their substations. KeyCensus now reads it from recorded traffic, and tells you which
             outstations are protected by Secure Authentication, and how well.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. Everything in it comes from the capture source, which reads
             packet captures and never sends a packet.""",
        "The changes",
    )
)

S.append(
    seg(
        s.points(
            "Why passive",
            [
                "Control systems can misbehave when they are scanned",
                "KeyCensus sends nothing to a DNP3 outstation or a Modbus device",
                "Point a capture source at recordings from a SPAN port or a tap",
            ],
            name="passive",
        ),
        """Control systems can misbehave when they are scanned, so KeyCensus never sends anything to a DNP3
             outstation. It reads the traffic you already record, from a span port or a network tap.""",
        "Passive only",
    )
)

S.append(
    seg(
        s.doc(
            D / "OT.md", "## DNP3 and Modbus, from recorded traffic", upto="An outstation seen without", name="dnp3"
        ),  # fmt: skip
        """DNP3 has no encryption of its own. Secure Authentication version 5 challenges critical requests with
             a MAC, and its messages travel in the clear. So a capture shows, for each outstation, whether
             sessions were authenticated, the MAC algorithm, the key wrap algorithm, the update key change
             method, and whether masters used aggressive mode.""",
        "DNP3",
    )
)

S.append(
    seg(
        s.points(
            "What you get",
            [
                "No Secure Authentication: <code>cleartext-protocol</code>, with the commands counted",
                "SHA-1 MACs or RSA-1024 key changes: <code>dnp3-sa-weak-algorithm</code>",
                "TLS on port 802 and 19999: Modbus/TCP Security and DNP3 over TLS",
            ],
            name="findings",
        ),
        """An outstation reached without Secure Authentication gets a medium finding, and the sessions that
             operated it are counted. One that relies on SHA-1 gets a finding of its own. TLS on the Modbus
             Security and DNP3 over TLS ports is named, and graded like any other T L S.""",
        "Findings",
    )
)

S.append(
    seg(
        s.points(
            "Tested on a real stack",
            [
                "Three outstations and a master built on an open-source DNP3 stack",
                "No SA, SA with HMAC-SHA-256, SA with HMAC-SHA-1 in aggressive mode",
                "Recorded in CI and read back as configured",
            ],
            name="tested",
        ),
        """In CI, three outstations and a master run on an open-source DNP3 stack with Secure Authentication:
             one without it, one with HMAC SHA 256, and one with HMAC SHA 1 in aggressive mode. The capture is
             read back, and each must come out as configured.""",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Point a <code>capture</code> source at recordings from your control network",
                "What is read, and what is not yet: <code>docs/OT.md</code>",
                "The rules: <code>docs/POLICY.md</code>",
            ],
            name="next",
        ),
        """Point a capture source at the recordings from your control network, and read O T dot M D for what is
             covered and what is not yet. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-39-0",
        "title": f"KeyCensus training 22: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.39.0: the capture source reads DNP3 from recorded traffic and reports each outstation's "
            "Secure Authentication: sessions protected or not, the MAC, key wrap and update key change methods, "
            "and aggressive mode, with findings for DNP3 without SA and for SA on SHA-1. Nothing is sent to an "
            "outstation."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "OT and DNP3: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/OT.md",
            "Policy rules: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md",
        ],
    },
    S,
)
