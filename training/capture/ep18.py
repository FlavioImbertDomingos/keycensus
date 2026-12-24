"""Episode 18: what's new in 0.35.0 (recorded traffic, CPE names, the NCCoE lab tests)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "18"
VERSION = "0.35.0"
D = REPO / "docs"

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Recorded traffic, CPE names, and NIST NCCoE's lab tests in CI.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. A new source reads packet captures and Zeek logs, so
             you can inventory networks where nobody may probe. Endpoints now carry C P E names for the software
             behind them. And the eight lab tests in NIST's NCCoE discovery guide now run in CI.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. We'll take the main changes in turn, starting with captures.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(D / "COLLECTORS.md", "## `capture`", upto="Zeek logs are read in TSV", name="capture-inputs"),
        """The other network sources ask each server what it offers. The capture source sends nothing. It reads
             what clients and servers actually negotiated, from a tcpdump file, a SPAN port or a cloud traffic
             mirror, or from the logs a Zeek sensor already writes. From a capture it reads each TLS handshake,
             both sides of each SSH key exchange, IKE on the VPN ports, and the first packets of HTTP/3,
             whose keys are public.""",
        "Recorded traffic",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "One `protocol` asset per server address",
            upto="Certificates from TLS 1.2",
            name="capture-assets",
        ),
        """Each server becomes one asset with counts over every session seen. Because it sees the clients too,
             it can tell you something a probe cannot: how many clients already offered the hybrid post-quantum
             group and were turned down. When that happens, the finding says the server is the one to change.
             Client addresses are counted, never stored.""",
    )
)

S.append(
    seg(
        s.doc(D / "CBOM.md", "## CPE names", name="cpe"),
        """Endpoints now carry C P E names, the identifiers vulnerability databases use, so a finding can be matched
             with the data your team already has. They come only from what the scan read: SSH banners, the web
             server's header with the new probe HTTP option, F5 and NetScaler versions, and OPC UA product URIs.
             A product KeyCensus does not recognise gets no name rather than a guess.""",
        "CPE names",
    )
)

S.append(
    seg(
        s.points(
            "NCCoE SP 1800-38B lab tests",
            [
                "C.1 and C.2: TLS 1.2 and SSH from replayed traffic, with tcpdump and Zeek",
                "C.3 and C.4: keystores made by openssl, keytool, ssh-keygen and gpg, on Ubuntu and Windows",
                "C.5 and C.6: the TLS libraries host programs ship",
                "C.7 and C.8: Java code, and a pull request through the gate",
            ],
            name="nccoe",
        ),
        """NIST's NCCoE describes eight functional tests for discovery tools. All eight now run in CI, on Ubuntu
             and on Windows, and the results are in the qualification document. Building them found real gaps,
             fixed in this release: Diffie-Hellman and X448 keys, SSH keys with unusual file names, and Java's
             Key Factory. The Windows job also found that the merge request gate failed on Windows, because of
             how files were written. That is fixed too.""",
        "The NCCoE lab tests",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The source: <code>type: capture</code>, <code>paths:</code>, in <code>docs/COLLECTORS.md</code>",
                "CPE names: <code>docs/CBOM.md</code>, and <code>probe_http: true</code> on the tls source",
                "The lab tests: <code>docs/QUALIFICATION.md</code>",
            ],
            name="next",
        ),
        """If a SPAN port or a Zeek sensor already exists on a network you cannot scan, point the capture source
             at its files. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-35-0",
        "title": f"KeyCensus training 18: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.35.0: a capture source that reads pcap files and Zeek logs and reports the TLS, SSH, IKE "
            "and HTTP/3 handshakes seen, with how many clients offered post-quantum key exchange; CPE 2.3 names for "
            "the products behind endpoints; and NIST NCCoE SP 1800-38B's eight lab tests in CI on Ubuntu and Windows."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "The capture source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Qualification: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/QUALIFICATION.md",
        ],
    },
    S,
)
