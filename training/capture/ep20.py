"""Episode 20: what's new in 0.37.0 (VPN tunnels and plaintext protocols in captures)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "20"
VERSION = "0.37.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "VPN tunnels and protocols with no encryption, read from recorded traffic.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Recorded traffic now shows two more things: the Open V P N
             and WireGuard tunnels on your network, and the servers that still carry data or logins with no
             encryption at all.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. Both changes are in the capture source, which reads packet
             captures and Zeek logs and never sends a packet.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md", "### VPN tunnels on the wire", upto="### Protocols with no encryption", name="tunnels"
        ),  # fmt: skip
        """Open V P N is recognised by its first packet, on any port, over U D P or TCP. When its control channel
             is not encrypted, the T L S handshake inside it is read like any other, so the key exchange is
             graded. When T L S crypt hides it, the asset says to read the key exchange from the configuration
             instead. WireGuard is recognised by its handshake, and every peer that answers one becomes an
             asset.""",
        "VPN tunnels",
    )
)

S.append(
    seg(
        s.points(
            "Why tunnels in captures matter",
            [
                "Tunnels nobody wrote down show up next to the configured ones",
                "WireGuard's key exchange is X25519: a quantum finding on every tunnel",
                "OpenVPN's advice: X25519MLKEM768 first in <code>tls-groups</code>",
            ],
            name="tunnels-why",
        ),
        """Configuration files only show the tunnels someone set up on purpose. Traffic shows all of them. Each
             tunnel gets the quantum key exchange finding, with advice for WireGuard and for Open V P N.""",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "### Protocols with no encryption",
            upto="Each server is a `protocol` asset",
            name="cleartext",
        ),  # fmt: skip
        """The same captures show servers speaking HTTP, FTP, SMTP, Telnet, LDAP, SNMP version 1 or 2c, and
             Modbus without T L S. Sessions that moved to T L S with STARTTLS are left out, and so are redirects to
             HTTPS and downloads of revocation lists, which are signed.""",
        "No encryption",
    )
)

S.append(
    seg(
        s.points(
            "Two new findings",
            [
                "<code>cleartext-protocol</code> (medium): what to move each protocol to",
                "<code>cleartext-credentials</code> (high): passwords, tokens or communities sent in the clear",
                "Only counts are kept: no request, user name or password",
            ],
            name="cleartext-findings",
        ),
        """A server seen carrying a protocol with no encryption gets a medium finding that names what to move to.
             One that received passwords, tokens or SNMP community strings in the clear gets a high one, with
             the advice to change those credentials. KeyCensus keeps only the number of sessions, never what was
             sent.""",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "Point a <code>capture</code> source at your pcaps or Zeek logs",
                "Tunnels and plaintext: <code>docs/COLLECTORS.md</code>, under <code>capture</code>",
                "The rules: <code>docs/POLICY.md</code>",
            ],
            name="next",
        ),
        """Point a capture source at the recordings you already keep, and look at the tunnels and the plaintext
             servers it finds. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-37-0",
        "title": f"KeyCensus training 20: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.37.0: the capture source recognises OpenVPN and WireGuard tunnels in recorded traffic, "
            "reads OpenVPN's TLS handshake where it is not encrypted, and reports servers that carry HTTP, FTP, "
            "SMTP, Telnet, LDAP, SNMP v1/v2c or Modbus/TCP with no encryption, and credentials sent in the clear."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The capture source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Policy rules: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md",
        ],
    },
    S,
)
