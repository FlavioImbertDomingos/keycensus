"""DNP3 (IEEE 1815) over TCP, read from recorded traffic: whether Secure Authentication protects it, and how.

DNP3 has no encryption of its own. Secure Authentication version 5 (IEEE 1815-2012 chapter 7, IEC 62351-5)
adds challenge-response authentication of critical requests, with session keys an update key wraps. Its
messages (object group 120) are in the clear, so a capture shows, for each outstation:

* whether any request was authenticated (an AUTH_REQUEST or AUTH_RESPONSE, or a group 120 object);
* the MAC algorithm of its challenges and key status (g120v1, g120v5): HMAC-SHA-1 truncated to 4, 8 or 10
  octets, HMAC-SHA-256 truncated to 8 or 16, or AES-GMAC;
* the key wrap algorithm of its session key changes (g120v5): AES-128 or AES-256;
* the update key change method a master asked for (g120v11): 3 to 5 symmetric, 67 to 71 RSA;
* whether masters used aggressive mode (g120v3) and whether control or write requests were sent.

Nothing else is kept: no point values, no keys, no user names. A frame is read through its link and transport
layers (CRC blocks removed, segments joined); a malformed one ends the reading of that direction.
"""

from __future__ import annotations

from typing import Any

START = b"\x05\x64"
FC_AUTH_REQUEST, FC_AUTH_REQUEST_NO_ACK, FC_AUTH_RESPONSE = 0x20, 0x21, 0x83
# requests that change something on the outstation: write, select, operate, direct operate (with and without
# acknowledgement), freezes, restarts, application start and stop, file writes
CONTROL_FUNCTIONS = {0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x10, 0x11,
                     0x12, 0x1F}  # fmt: skip
MAC_ALGORITHMS = {1: "HMAC-SHA-1 truncated to 4 octets", 2: "HMAC-SHA-1 truncated to 10 octets",
                  3: "HMAC-SHA-256 truncated to 8 octets", 4: "HMAC-SHA-256 truncated to 16 octets",
                  5: "HMAC-SHA-1 truncated to 8 octets", 6: "AES-GMAC"}  # fmt: skip
WEAK_MACS = {1, 2, 5}  # SHA-1
KEY_WRAP = {1: "AES-128 key wrap", 2: "AES-256 key wrap"}
KEY_CHANGE_METHODS = {3: "AES-128 / HMAC-SHA-1", 4: "AES-256 / HMAC-SHA-256", 5: "AES-256 / AES-GMAC",
                      67: "RSA-1024 / DSA SHA-1 / HMAC-SHA-1", 68: "RSA-2048 / DSA SHA-256 / HMAC-SHA-256",
                      69: "RSA-3072 / DSA SHA-256 / HMAC-SHA-256", 70: "RSA-2048 / DSA SHA-256 / AES-GMAC",
                      71: "RSA-3072 / DSA SHA-256 / AES-GMAC"}  # fmt: skip
WEAK_KEY_CHANGE = {3, 67}  # SHA-1, and RSA-1024


def looks_like_dnp3(first: bytes) -> bool:
    """A link frame header: 05 64, a length of at least 5, and a valid header CRC."""
    return len(first) >= 10 and first[:2] == START and first[2] >= 5 and crc(first[:8]) == first[8:10]


def crc(data: bytes) -> bytes:
    """DNP3's CRC-16 (polynomial 0x3D65, reflected), as the two octets a frame carries."""
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1
    return (~c & 0xFFFF).to_bytes(2, "little")


def frames(stream: bytes) -> list[bytes]:
    """The user data of each link frame in a TCP stream, CRC blocks removed."""
    out, at = [], 0
    while at + 10 <= len(stream) and stream[at : at + 2] == START:
        length = stream[at + 2]
        data_len = length - 5
        if data_len < 0 or crc(stream[at : at + 8]) != stream[at + 8 : at + 10]:
            break
        blocks = (data_len + 15) // 16
        end = at + 10 + data_len + 2 * blocks
        if end > len(stream):
            break
        body, p = b"", at + 10
        for i in range(blocks):
            n = min(16, data_len - 16 * i)
            body += stream[p : p + n]
            p += n + 2
        out.append(body)
        at = end
    return out


def fragments(stream: bytes) -> list[bytes]:
    """Application fragments: transport segments (FIR to FIN) joined."""
    out, cur = [], None
    for body in frames(stream):
        if not body:
            continue
        th, seg = body[0], body[1:]
        if th & 0x40:  # FIR
            cur = bytearray()
        if cur is None:
            continue
        cur += seg
        if th & 0x80:  # FIN
            out.append(bytes(cur))
            cur = None
    return out


def _g120(frag: bytes, at: int) -> tuple[int, bytes] | None:
    """(variation, object data) of a group 120 object at `at`, for the qualifiers SA uses."""
    if at + 3 > len(frag) or frag[at] != 0x78:
        return None
    var, qual = frag[at + 1], frag[at + 2]
    if qual == 0x5B and at + 6 <= len(frag):  # one object, two-octet size prefix
        size = int.from_bytes(frag[at + 4 : at + 6], "little")
        return var, frag[at + 6 : at + 6 + size]
    if qual == 0x07 and at + 4 <= len(frag):  # count, fixed-size objects
        return var, frag[at + 4 :]
    return None


def session(cs: bytes, sc: bytes) -> dict[str, Any] | None:
    """What one DNP3 connection shows about Secure Authentication; None if neither side speaks DNP3."""
    requests, responses = fragments(cs), fragments(sc)
    if not requests and not responses:
        return None
    facts: dict[str, Any] = {"authenticated": False, "writes": False, "aggressive_mode": False,
                             "mac": set(), "key_wrap": set(), "key_change": set()}  # fmt: skip
    for frag, is_request in [(f, True) for f in requests] + [(f, False) for f in responses]:
        if len(frag) < 2:
            continue
        fc = frag[1]
        at = 2 if is_request else 4
        obj = _g120(frag, at)
        if is_request and fc in CONTROL_FUNCTIONS:
            facts["writes"] = True
        if fc in (FC_AUTH_REQUEST, FC_AUTH_REQUEST_NO_ACK, FC_AUTH_RESPONSE) or obj:
            facts["authenticated"] = True
        if not obj:
            continue
        var, data = obj
        if var == 3 and is_request:
            facts["aggressive_mode"] = True
        elif var == 1 and len(data) >= 8:  # challenge: CSQ, USR, MAL, reason
            facts["mac"].add(data[6])
        elif var == 5 and len(data) >= 9:  # key status: KSQ, USR, key wrap, status, MAL
            facts["key_wrap"].add(data[6])
            facts["mac"].add(data[8])
        elif var == 11 and data:  # update key change request: method first
            facts["key_change"].add(data[0])
    facts["mac"].discard(0)  # before the first session key change, a key status names no MAC (code 0)
    facts["key_wrap"].discard(0)
    return facts
