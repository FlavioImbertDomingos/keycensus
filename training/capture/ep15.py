"""Episode 15: what's new in 0.32.0 (HTTP/3 over QUIC, WireGuard, the new demo sources)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "15"
VERSION = "0.32.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "HTTP/3 over QUIC, WireGuard tunnels, and a demo with a plant controller and a half-migrated website.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. KeyCensus now reads the key exchange HTTP/3 clients get
             over QUIC, and the WireGuard tunnels configured on your servers. The demo gains a plant controller,
             a website partway through its migration, and a VPN tunnel to try them on.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We will go through each change, and where to read more.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "### HTTP/3 and QUIC", upto="An endpoint that answers", name="quic"),
        """HTTP/3 runs TLS 1.3 inside QUIC, over UDP, and it is often configured apart from TLS on TCP: a
             separate module in the web server, or a CDN's QUIC edge. Browsers switch to HTTP/3 as soon as a site
             offers it. With probe quic on a TLS source, KeyCensus reads the server's first QUIC packets, whose
             keys anyone can derive, and records the group HTTP/3 clients get. It completes no handshake and
             sends no HTTP request.""",
        "HTTP/3 over QUIC",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "An endpoint that answers gets a second", upto="## `ssh`", name="quic-finding"),
        """Each host that answers gets a second asset, named with slash U D P, next to the TCP one. When the two
             paths disagree, one hybrid and one classical, the host gets a new finding, QUIC key exchange
             differs. The usual case is a migrated TLS configuration with HTTP/3 left on x25519, so much of the
             site's traffic can still be recorded now and read later.""",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "### WireGuard", upto="## `tls`", name="wireguard"),
        """The files source now reads WireGuard configuration files. Each tunnel becomes an asset with its peers
             and whether each one has a preshared key. WireGuard is always Curve25519, so every tunnel gets the
             quantum key exchange finding, and the advice says which peers lack a preshared key, the symmetric
             layer WireGuard mixes into the handshake. The interface's private key gets the usual file checks,
             and no private or preshared key is kept.""",
        "WireGuard tunnels",
    )
)

S.append(
    seg(
        s.doc(REPO / "README.md", "| Source | What it is |", upto="Every finding says what is wrong", name="demo"),
        """The demo now has something for each of these. Plant is a pretend filling-line controller speaking
             OPC UA, which still offers no security and a deprecated policy. Web is a website whose TCP side is
             hybrid while its HTTP/3 is still classical. And the demo files include a WireGuard tunnel with one
             peer missing its preshared key. Start the demo and look for them in the report.""",
        "The demo",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "HTTP/3: <code>probe_quic: true</code> on a <code>tls</code> source, <code>docs/COLLECTORS.md</code>",
                "WireGuard: <code>wg*.conf</code> through the <code>files</code> source",
                "Try both on the demo: <code>docker compose up -d</code>",
            ],
            name="next",
        ),
        """The core episodes of the series still apply; this release adds to them. Each change has its own
             section in the documentation, and the full notes are in the changelog.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-32-0",
        "title": f"KeyCensus training 15: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.32.0: the key exchange HTTP/3 clients get over QUIC, compared with TLS on TCP; WireGuard "
            "tunnels, peers and preshared keys from configuration files; and a demo with an OPC UA plant "
            "controller, a half-migrated website and a VPN tunnel."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Sources: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
        ],
    },
    S,
)
