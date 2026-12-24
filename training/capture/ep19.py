"""Episode 19: what's new in 0.36.0 (DTLS, OpenVPN configurations, IKEv2 post-quantum extensions)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "19"
VERSION = "0.36.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "DTLS services, OpenVPN configurations, and IKE gateways ready for post-quantum keys.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. A new source probes D T L S, which is T L S over U D P.
             The files source now reads Open V P N configurations and their keys. And VPN gateways get a check
             that they can carry post-quantum keys and signatures at all.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We'll take the three changes in turn, starting with D T L S.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `dtls`", upto="One `protocol` asset per endpoint", name="dtls"),
        """D T L S protects the media keys of voice and video calls, the fast path of many VPN clients, and IoT
             gateways. Migration plans that cover T L S on TCP tend to miss it. The new source sends a
             ClientHello as a current client would, with the hybrid post-quantum group first, answers the
             server's address check, and reads its first reply. The ClientHello is split into small fragments,
             so the large post-quantum key share crosses any network.""",
        "DTLS",
    )
)

S.append(
    seg(
        s.points(
            "What the DTLS source reports",
            [
                "Version, cipher suite and key exchange group, ML-KEM in DTLS 1.3 included",
                "The certificate, from a DTLS 1.2 answer",
                "Whether DTLS 1.0 is still accepted, with <code>probe_legacy</code>",
                "The TLS rules, with advice that a hybrid needs DTLS 1.3",
            ],
            name="dtls-findings",
        ),
        """Each endpoint becomes one asset, and the T L S rules apply to it. A hybrid key exchange needs D T L S
             1.3, so the advice says so. It is tested in CI against Open S S L 4.1, the first release with D T L S
             1.3, and the capture source reads D T L S from recorded traffic too.""",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "### OpenVPN", upto="A configuration with `tls-groups`", name="openvpn"),
        """Open V P N wraps its handshake in its own packets, so no T L S probe can read it. Its configuration
             files say what it uses. Each profile and server file becomes a tunnel asset with its ciphers, its
             key exchange groups and its minimum version. The certificates and the key written inside a profile
             become assets too. Each static key is recorded by a digest, never the key, so one key handed to a
             hundred laptops shows up as one value.""",
        "OpenVPN",
    )
)

S.append(
    seg(
        s.points(
            "OpenVPN findings",
            [
                "<code>tls-groups</code> with only classical groups: the quantum key exchange finding",
                "<code>openvpn-weak-setting</code>: BF-CBC, <code>auth MD5</code>, TLS 1.0, compression, static-key mode",
                "The inline private key: the usual file checks",
            ],
            name="openvpn-findings",
        ),
        """A profile that pins classical groups gets the quantum key exchange finding, with the setting to
             change. Old profiles that still use Blowfish, MD5, compression or a static key get a high finding.
             Tested on files and keys made by Open V P N 2.6.""",
    )
)

S.append(
    seg(
        s.points(
            "IKEv2 gateways and post-quantum keys",
            [
                "ML-KEM key shares travel in IKE_INTERMEDIATE (RFC 9242)",
                "ML-DSA certificates and signatures need IKE fragmentation (RFC 7383)",
                "<code>ike-pq-extensions-missing</code>: a gateway without them cannot move",
            ],
            name="ike",
        ),
        """Post-quantum keys and signatures are large. In IKE they need two extensions, one for the extra key
             exchanges and one to split messages that no longer fit in a packet. A gateway without them cannot
             move to post-quantum IKE, whatever its settings say, so it now gets an informational finding, from
             the IKE probe or from recorded traffic.""",
        "IKE",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "DTLS: <code>type: dtls</code>, <code>endpoints:</code>, in <code>docs/COLLECTORS.md</code>",
                "OpenVPN: add <code>/etc/openvpn</code> and your profiles to a files source",
                "The rules: <code>docs/POLICY.md</code>",
            ],
            name="next",
        ),
        """Add your call gateways and VPN concentrators to a D T L S source, and the folders that hold your Open
             V P N profiles to a files source. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-36-0",
        "title": f"KeyCensus training 19: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.36.0: a dtls source for DTLS 1.2 and 1.3 services (VoIP, WebRTC, VPN fast paths, CoAP) "
            "with ML-KEM in DTLS 1.3; OpenVPN profiles, configurations and static keys in the files source; and "
            "a finding for IKEv2 gateways without IKE_INTERMEDIATE or fragmentation."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The dtls source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Policy rules: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/POLICY.md",
        ],
    },
    S,
)
