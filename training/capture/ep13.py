"""Episode 13, a topic episode: plant networks, OT and OPC UA (from docs/OT.md)."""

from common import EPISODES, REPO, Screens, seg, write_episode

EP = "13"
OT = REPO / "docs/OT.md"

s = Screens(EPISODES / EP / "screens", EP, "Plant networks: OT and OPC UA")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · Topic",
            "Plant networks: OT and OPC UA",
            "What operational technology is, how OPC UA protects its traffic, and how KeyCensus reads a server "
            "without disturbing it.",
        ),
        """This episode is for IT security, PKI and post-quantum teams asked to bring a plant into the
             cryptographic inventory. We will cover what operational technology is in IT terms, how OPC UA
             protects its traffic, exactly what KeyCensus sends to a server, what its findings mean on a plant
             floor, and where post-quantum migration stands for OT.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(OT, "## What OT is", upto="OT differs from IT", name="what-ot-is"),
        """Operational technology, or OT, is the computing that runs physical processes: the controllers in
             a factory, a water plant, a substation or a building. IT moves and stores information; OT opens
             valves and turns motors. The table maps each part to something familiar. A PLC is a rugged computer
             wired to machines. An HMI is the operator's screen. SCADA supervises whole sites, a historian stores
             process values over time, and a gateway connects plant protocols to the rest of the network.""",
        "What OT is",
    )
)

S.append(
    seg(
        s.doc(OT, "OT differs from IT", upto="Networks are usually", name="ot-vs-it"),
        """Four differences shape how you inventory a plant. Equipment stays in service for decades, so very
             old controllers sit next to new ones. Safety and availability come first, so a controller changes in
             a planned outage, not when a scanner finds something. Many older protocols have no authentication or
             encryption at all. And plants are now connected to IT networks and the cloud, so a weakness on the
             plant floor can be reached from outside it.""",
    )
)

S.append(
    seg(
        s.flow(
            "Where OPC UA sits",
            [
                ("Field and control", "Sensors, drives and PLCs running the process", "#e5534b"),
                ("Supervisory", "HMIs, SCADA servers and historians", "#d29922"),
                ("Plant DMZ", "Gateways and the systems IT may reach", "#4c8dff"),
                ("Enterprise", "Business systems, analytics and the cloud", "#3fb950"),
            ],
            name="levels",
        ),
        """Plant networks are usually drawn in levels: field devices and controllers at the bottom, supervisory
             systems above them, a plant DMZ, then the enterprise network. IEC 62443 groups them into zones,
             joined by conduits that should carry only the traffic they need. OPC UA is the protocol most often
             found in those conduits, which is why it is the first OT protocol KeyCensus reads.""",
    )
)

S.append(
    seg(
        s.doc(OT, "## How OPC UA protects its traffic", upto="The security policies in use today", name="opcua"),
        """OPC UA is the current standard for exchanging data between OT systems and with IT. A PLC, gateway
             or historian runs an OPC UA server, and clients connect to read or write values. Its security will
             look familiar if you know TLS. Each server and client has an X.509 certificate. A security policy is
             like a cipher suite. The security mode is none, sign, or sign and encrypt. And an endpoint is one
             combination of URL, policy, mode and the kinds of sign-in it accepts.""",
        "How OPC UA protects its traffic",
    )
)

S.append(
    seg(
        s.doc(OT, "The security policies in use today", upto="## What KeyCensus sends", name="policies"),
        """These are the security policies in use today. None means no protection. Basic128Rsa15 and Basic256
             are deprecated, because they rely on SHA-1 and older RSA padding. The current ones use RSA with SHA-256,
             or elliptic curves. The weakness is in what a server offers: many publish a None or deprecated
             endpoint next to a secure one so that old clients keep working, and the weakest endpoint a server
             offers is the one an attacker can use.""",
    )
)

S.append(
    seg(
        s.flow(
            "What KeyCensus sends",
            [
                ("Hello", "The UA TCP greeting", "#4c8dff"),
                ("Open channel", "With the None policy, which the standard allows for discovery", "#4c8dff"),
                ("GetEndpoints", "Policies, modes, sign-in kinds and the server certificate", "#3fb950"),
                ("Close", "No session, no sign-in, no values read or written", "#4c8dff"),
            ],
            name="probe",
        ),
        """Every OPC UA server answers one request from any client before any sign-in: GetEndpoints, the list
             of endpoints it offers. That list is how a client finds the secure endpoint in the first place.
             KeyCensus sends a hello, opens a channel with no security, asks for the endpoints and closes the
             channel. It creates no session, signs in as no one and never reads or writes a value, so the
             process the server controls is not touched.""",
        "What KeyCensus sends to a server",
        deps=[{"kind": "doc", "file": "docs/OT.md", "section": "## What KeyCensus sends", "upto": "Even so"}],
    )
)

S.append(
    seg(
        s.doc(OT, "Even so, the request is traffic", upto="## Reading the findings", name="safety"),
        """Even so, it is traffic on a plant network, and OT teams want to know about all of it. Agree every
             scan with the plant's owner and its OT security lead, in writing. Start with gateways, historians and
             SCADA servers before any controller. List servers by name in an opcua source rather than sweeping
             address ranges. And run KeyCensus from a host the plant already trusts for monitoring, not through a
             firewall change made for the scan.""",
    )
)

S.append(
    seg(
        s.doc(OT, "## Reading the findings", upto="Sign-only endpoints", name="findings"),
        """Three findings are specific to OPC UA, and all are high. No security means a client can connect
             with no signing or encryption. Deprecated policy means a connection can be pushed down to SHA-1. Clear
             text sign-in means passwords are accepted where nothing protects them. Each row says what to do
             first, and every fix is planned with the plant, because a client that still depends on the weak
             endpoint stops working when it is removed.""",
        "Reading the findings",
    )
)

S.append(
    seg(
        s.doc(OT, "Sign-only endpoints are recorded", upto="## Post-quantum", name="extra"),
        """Sign-only endpoints are recorded but get no finding: signing stops tampering, and many plants accept
             that process values can be read. In each server's details, look at best, the endpoint a careful
             client would choose, the full list of endpoints with their sign-in kinds, and the application and
             product names, which usually tell you the vendor.""",
    )
)

S.append(
    seg(
        s.doc(OT, "## Post-quantum: where OT stands", upto="Mosca's inequality", name="pqc"),
        """No OPC UA security policy uses post-quantum algorithms yet, so KeyCensus marks every server
             quantum-vulnerable and says plainly that there is nothing to switch on today. What you can do now:
             know every server and the policy its clients use, move off the deprecated policies, keep OPC UA
             traffic inside zones and approved conduits, and ask each vendor for a post-quantum roadmap.""",
        "Post-quantum: where OT stands",
    )
)

S.append(
    seg(
        s.doc(OT, "Mosca's inequality", upto="## Not covered yet", name="mosca"),
        """Mosca's inequality reads differently in OT. A tank temperature from today is of little use years
             from now, so harvest now, decrypt later matters less. What matters more is authenticity: with broken
             signatures, an attacker on the network can send commands that look genuine. And the equipment's
             lifetime replaces the data's, so give a plant application its expected service life as confidential
             years, and the migration plan ranks it accordingly. Firmware signing keys belong in the inventory
             too.""",
    )
)

S.append(
    seg(
        s.doc(OT, "## Not covered yet", upto="## Sources", name="not-covered"),
        """KeyCensus reads OPC UA servers only. Modbus, DNP3, PROFINET and OPC Classic are not read yet, and the
             roadmap explains why most of them will be read from configuration and asset lists rather than
             probed. The collector has been tested against the asyncua server, not yet against a vendor PLC.""",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The whole topic: <code>docs/OT.md</code>",
                "The source and its options: <code>type: opcua</code> in <code>docs/COLLECTORS.md</code>",
                "Ranking plant applications: <code>risk:</code> and <code>keycensus pqc-plan</code>",
                "What is planned for other OT links: <code>docs/ROADMAP.md</code>",
            ],
            name="next",
        ),
        """Everything in this episode is in the OT page of the documentation, with its sources. Start small,
             with one gateway and the plant's agreement, and let the inventory grow from there.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "plant-networks-ot-and-opc-ua",
        "title": "KeyCensus training 13: Plant networks, OT and OPC UA",
        "description": (
            "Operational technology in IT terms, how OPC UA protects its traffic (certificates, security policies "
            "and modes), what KeyCensus sends to a server and why it does not disturb the process, the three OPC UA "
            "findings, and where post-quantum migration stands for plants."
        ),
        "links": [
            "OT and OPC UA: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/OT.md",
            "The opcua source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
        ],
    },
    S,
)
