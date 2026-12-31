# Plant networks: OT and OPC UA

This page is for IT security, PKI and post-quantum teams asked to bring a plant into the cryptographic
inventory. It explains what operational technology is in IT terms, how OPC UA protects its traffic, how
KeyCensus reads an OPC UA server without disturbing it, what its findings mean on a plant floor, and where
post-quantum migration stands for OT. The collector's options are in
[COLLECTORS.md](COLLECTORS.md#opcua--opc-ua-servers).

## What OT is

Operational technology (OT) is the computing that runs physical processes: the controllers in a factory, a
water treatment plant, a power substation, a pipeline, or a building's heating and lifts. IT moves and stores
information; OT opens valves, turns motors and reads sensors.

| Part | What it does | IT comparison |
|---|---|---|
| PLC (programmable logic controller) | A rugged computer wired to machines, running the control logic in a loop | An appliance that cannot be patched on your schedule |
| HMI (human-machine interface) | The screens operators use to watch and steer a process | A thick client |
| SCADA and DCS | Supervise a whole site or many sites | A monitoring and orchestration platform |
| Historian | Stores process values over time | A time-series database |
| Gateway | Connects plant protocols to the rest of the network, often over OPC UA | An API gateway |

OT differs from IT in ways that shape how you inventory it:

- Equipment stays in service for 15 to 30 years. A plant may run controllers designed before encryption was
  normal, next to ones installed last month.
- Safety and availability come first. A controller is changed in a planned outage, sometimes once a year,
  not when a scanner finds something.
- Many older protocols (Modbus, DNP3, PROFINET, OPC Classic over DCOM) were built for closed networks and have
  no authentication or encryption of their own.
- Plants are increasingly connected to IT networks and the cloud, through gateways and remote access, so a
  weakness on the plant floor can be reached from outside it.

Networks are usually described in levels (the Purdue model): field devices and controllers at the bottom,
supervisory systems above them, a plant DMZ, then the enterprise network. IEC 62443 groups them into zones,
connected by conduits that should carry only the traffic they need. OPC UA is the protocol most often found in
those conduits, which is why it is the first OT protocol KeyCensus reads.

## How OPC UA protects its traffic

OPC UA (Open Platform Communications Unified Architecture, IEC 62541) is the current standard for exchanging
data between OT systems and with IT. A PLC, gateway or historian runs an OPC UA server; HMIs, historians and
cloud services connect as clients to read values ("tank 3 temperature") or write them ("pump speed 40%"). The
usual port is TCP 4840.

Its security will look familiar to anyone who knows TLS:

| OPC UA | What it is | TLS comparison |
|---|---|---|
| Application instance certificate | An X.509 certificate for each server and each client | Server and client certificates |
| Security policy | A named set of algorithms for one connection | A cipher suite |
| Security mode | `None`, `Sign` (tamper-proof, readable) or `SignAndEncrypt` | Roughly: no TLS, integrity only, full TLS |
| User token | Anonymous, user name and password, certificate, or an issued token | Application-level sign-in |
| Endpoint | One combination of URL, policy, mode and accepted user tokens | One listener's configuration |

The security policies in use today:

| Policy | Key agreement and signatures | Hash | Status |
|---|---|---|---|
| `None` | none | none | no protection at all |
| `Basic128Rsa15` | RSA with PKCS#1 v1.5 encryption | SHA-1 | deprecated (OPC 10000-7) |
| `Basic256` | RSA-OAEP | SHA-1 | deprecated (OPC 10000-7) |
| `Basic256Sha256` | RSA-OAEP, RSA PKCS#1 v1.5 signatures | SHA-256 | current, most widely supported |
| `Aes128_Sha256_RsaOaep` | RSA-OAEP | SHA-256 | current |
| `Aes256_Sha256_RsaPss` | RSA-OAEP with SHA-256, RSA-PSS signatures | SHA-256 | current |
| `ECC_nistP256`, `ECC_nistP384` | ECDH and ECDSA | SHA-256, SHA-384 | current, newer and less widely supported |
| `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`, `ECC_curve25519`, `ECC_curve448` | ECDH and ECDSA or EdDSA | SHA-256 or longer | current, newer |

The weakness is in what a server offers. A server can publish several endpoints at once, including one with
mode `None` or a deprecated policy, and many do so that old clients keep working. Each client picks an
endpoint, so the weakest endpoint a server offers is the one an attacker in the path, or a careless client
configuration, can use. The same applies to user tokens: a server that accepts user names and passwords on an
endpoint with no security receives those passwords in clear text unless the token has its own encryption.

## What KeyCensus sends to a server

Every OPC UA server answers one request from any client before any sign-in: GetEndpoints, the list of
endpoints it offers with their policies, modes, user tokens and the server certificate. That list is how a
client finds the secure endpoint in the first place, so answering it is part of the server's normal work.
KeyCensus sends exactly this:

1. Hello, the UA TCP greeting.
2. OpenSecureChannel with the `None` policy, which the standard allows for discovery.
3. GetEndpoints.
4. CloseSecureChannel.

It creates no session, signs in as no one, and never reads or writes a value, so the process the server
controls is not touched. A server that does not answer, or is not an OPC UA server, is recorded in state
`unknown` with the error instead of being retried.

Even so, the request is traffic on a plant network, and OT teams want to know about all of it:

- Agree every scan with the plant's owner and its OT security lead, in writing, with the addresses and the
  time.
- Start with gateways, historians and SCADA servers, usually in the plant DMZ or the supervisory level,
  before any controller.
- List servers by name in an `opcua` source rather than sweeping ranges. The `network` source probes OPC UA
  only on ports you add to its `ports:` on purpose (`4840: opcua`), and its default ports leave it out.
- Run KeyCensus from a host the plant already trusts for monitoring, inside the zone or across an approved
  conduit, not through a firewall change made for the scan.

```yaml
sources:
  - name: plant-opcua
    type: opcua
    endpoints: ["opc-gw.plant.example", "historian.plant.example:4841", "opc.tcp://10.40.2.15:4840/UA/Server"]
    timeout: 5
    tags: {zone: plant-dmz, site: phoenix-1}
```

## Reading the findings

| Finding | What it means on a plant floor | What to do first |
|---|---|---|
| `opcua-no-security` (high) | A client can connect with no signing or encryption. Anyone who reaches the port can read values and, where the address space allows it, write them, and an attacker in the path can change what is read or written. The title says when anonymous users are let in too. | Remove the `None` endpoint, or keep it only on a separate discovery server. Require `SignAndEncrypt` on endpoints that can write. Plan the change with the plant: a client still using `None` stops working. |
| `opcua-deprecated-policy` (high) | The server still offers `Basic128Rsa15` or `Basic256`. A client that offers them too, or an attacker in the middle, can push the connection down to SHA-1 and PKCS#1 v1.5. | Find the clients that need them (the server's session diagnostics or log usually show which policy each session uses), update or replace those clients, then remove the policies. |
| `opcua-cleartext-sign-in` (high) | User names and passwords are accepted on an endpoint with no security, and the token policy does not encrypt them. | Give the user token policy its own security policy (for example `Basic256Sha256`), or accept sign-in only on `SignAndEncrypt` endpoints. Change any password used there. |
| `quantum-vulnerable-key-exchange` (medium) | Every current policy agrees its keys with RSA or ECDH, so every server gets it (see below). | Nothing to switch on yet; record it, and prefer the strongest policy your clients support. |
| Certificate findings | The server's certificate joins the inventory with the usual checks: expiry, key size, signature hash, self-signed. | Plants often run self-signed application certificates for years; plan renewals into outages. |

Sign-only endpoints are recorded (`extra.opcua.sign_only`) but get no finding: signing stops tampering, and many
plants accept that process values can be read. The controls named on each finding are IEC 62443-3-3 SR 3.1
and SR 4.1 (communication integrity and confidentiality) and NIST SP 800-82 Rev. 3.

Three things are worth reading in each server's `extra.opcua`: `best` (the endpoint a careful client would
choose), the full `endpoints` list with each endpoint's user tokens, and `application_uri` and `product_uri`,
which usually name the vendor and product.

## Post-quantum: where OT stands

No OPC UA security policy uses post-quantum algorithms yet. KeyCensus therefore marks every OPC UA server
quantum-vulnerable and says plainly that there is nothing to switch on today. What a migration plan can do
now:

- Know every server and which policy its clients actually use. That is the inventory this page is about.
- Move from the deprecated policies to `Basic256Sha256`, `Aes256_Sha256_RsaPss` or an ECC policy, with RSA
  keys of 3072 bits or more where RSA stays. Under the `cnsa` pack, `ECC_nistP384` is the one policy that
  meets CNSA 1.0.
- Keep OPC UA traffic inside zones and approved conduits, so a future attack on the cryptography still needs
  network access.
- Ask each vendor when their products will support post-quantum policies once the OPC Foundation publishes
  them, and put that in procurement requirements for new equipment.

Mosca's inequality reads differently in OT. For most process values, harvest-now-decrypt-later matters less
than in IT: a tank temperature from 2027 is of little use in 2040. What matters more is authenticity: once a
quantum computer can break RSA and elliptic-curve signatures, an attacker who reaches the network can
impersonate servers and clients, and send commands that look genuine. And the equipment lifetime replaces
the data lifetime in the inequality: a controller installed this year with no upgrade path is likely to
still be running in the 2030s, when NIST plans to disallow the algorithms it uses. For that reason, the
`risk:` block of a plant application should use the equipment's expected service life as `confidential_years`,
so that `pqc-plan` ranks it accordingly (see the migration order in [PQC-TIMELINE.md](PQC-TIMELINE.md)).

Firmware signing is the other OT concern. Signed firmware updates protect controllers for their whole life,
and CNSA 2.0 asks for post-quantum signatures (LMS, XMSS or ML-DSA) on software and firmware signing by
2030. Inventory the signing keys of your OT vendors' update chains where you hold them, for example in an
HSM scanned by the `pkcs11` source with `tags: {cnsa_category: signing}`.

## DNP3 and Modbus, from recorded traffic

KeyCensus never sends anything to a DNP3 outstation or a Modbus device: control systems can misbehave when
scanned. It reads them from packet captures and Zeek logs instead, with the `capture` source, which is
passive (see [COLLECTORS.md](COLLECTORS.md), `capture`).

DNP3 has no encryption of its own. Secure Authentication version 5 (IEEE 1815-2012 chapter 7, IEC 62351-5)
challenges critical requests with a MAC and session keys that an update key wraps. Its messages are in the
clear, so a capture shows, for each outstation:

| What | Read from |
|---|---|
| Sessions with and without Secure Authentication | authentication requests and responses, and group 120 objects |
| MAC algorithm: HMAC-SHA-1 (4, 8 or 10 octets), HMAC-SHA-256 (8 or 16 octets) or AES-GMAC | challenges (g120v1) and key status (g120v5) |
| Key wrap: AES-128 or AES-256 | key status (g120v5) |
| Update key change method: 3 to 5 symmetric, 67 to 71 RSA | update key change requests (g120v11) |
| Aggressive mode, and whether control or write requests were sent | g120v3, and the request function codes |

An outstation seen without Secure Authentication gets `cleartext-protocol` (medium), and the sessions that
wrote to it or operated its outputs are counted. One that uses SHA-1 MACs or the SHA-1 or RSA-1024 key change
methods gets `dnp3-sa-weak-algorithm` (medium). Plain Modbus/TCP on port 502 gets `cleartext-protocol` too.
TLS on port 802 is named Modbus/TCP Security, and TLS on port 19999 DNP3 over TLS (IEC 62351-3), and the TLS
rules grade them like any other TLS service.

This is tested in CI on traffic recorded live from cB-Sigma/dnp3, an open-source DNP3 stack with Secure
Authentication v5: an outstation without it, one with HMAC-SHA-256 and AES-256 key wrap, and one with
HMAC-SHA-1, AES-128 and aggressive mode, each read and operated by a master. It has not met a vendor's
outstation yet ([QUALIFICATION.md](QUALIFICATION.md)).

## Not covered yet

DNP3 over UDP, Secure Authentication version 6, and the role a Modbus/TCP Security client certificate carries
(it is in the client's certificate, which TLS 1.3 encrypts) are not read. The DNP3 XML Device Profile records
Secure Authentication settings in its section 1.12, but its schema is available only to DNP Users Group
members, so KeyCensus does not parse it. PROFINET and OPC Classic are not read. The OPC UA collector has been tested against the asyncua
server and a fake server, not yet against a PLC or a vendor server ([QUALIFICATION.md](QUALIFICATION.md)).

## Sources

- OPC Foundation, OPC 10000-2 (security model), OPC 10000-4 (services, including GetEndpoints) and
  OPC 10000-7 (profiles, including the security policies and their deprecation): https://reference.opcfoundation.org/
- IEC 62443-3-3, System security requirements and security levels.
- IEEE 1815-2012, DNP3, chapter 7 (Secure Authentication version 5) and Annex A (object group 120); IEC/TS
  62351-5 and IEC 62351-3 (TLS profile).
- Modbus Organization, MB-TCP-Security v36 (2021): https://www.modbus.org/docs/MB-TCP-Security-v36_2021-07-30.pdf
- NIST SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security: https://csrc.nist.gov/pubs/sp/800/82/r3/final
- NIST Cryptographic Transitions, timelines: https://csrc.nist.gov/projects/crypto-transitions/timelines
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards: https://csrc.nist.gov/pubs/ir/8547/final
- NSA, CNSA 2.0 FAQ: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
