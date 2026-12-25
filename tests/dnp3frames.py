"""DNP3 frames for tests, built to IEEE 1815-2012: link frames with a CRC per 16-octet block, one transport
segment per frame, and the Secure Authentication objects of group 120 as clause 7 and Annex A lay them out."""

from __future__ import annotations

import struct

from keycensus.collectors.dnp3_wire import crc

MASTER, OUTSTATION = 1, 10


def frame(user_data: bytes, from_master: bool) -> bytes:
    """One link frame (unconfirmed user data) carrying `user_data`, with its CRCs."""
    ctrl = 0xC4 if from_master else 0x44  # DIR, PRM, function 4 (unconfirmed user data)
    dest, src = (OUTSTATION, MASTER) if from_master else (MASTER, OUTSTATION)
    head = b"\x05\x64" + bytes([5 + len(user_data), ctrl]) + struct.pack("<HH", dest, src)
    out = head + crc(head)
    for i in range(0, len(user_data), 16):
        block = user_data[i : i + 16]
        out += block + crc(block)
    return out


def fragment(app: bytes, from_master: bool, seq: int = 0) -> bytes:
    """An application fragment in as many frames as its size needs (249 octets of it per segment)."""
    chunks = [app[i : i + 249] for i in range(0, len(app), 249)] or [b""]
    out = b""
    for n, chunk in enumerate(chunks):
        th = (seq + n) & 0x3F | (0x40 if n == 0 else 0) | (0x80 if n == len(chunks) - 1 else 0)
        out += frame(bytes([th]) + chunk, from_master)
    return out


def request(fc: int, objects: bytes = b"", seq: int = 0) -> bytes:
    return fragment(bytes([0xC0 | seq & 0x0F, fc]) + objects, True, seq)


def response(fc: int, objects: bytes = b"", seq: int = 0) -> bytes:
    return fragment(bytes([0xC0 | seq & 0x0F, fc, 0x00, 0x00]) + objects, False, seq)


def g120(variation: int, data: bytes) -> bytes:
    """A free-format group 120 object: one object, with a two-octet size prefix (qualifier 0x5B)."""
    return bytes([0x78, variation, 0x5B, 0x01]) + struct.pack("<H", len(data)) + data


READ_CLASS0 = b"\x3c\x01\x06"
CROB = bytes([0x0C, 0x01, 0x17, 0x01, 0x00, 0x03, 0x01]) + struct.pack("<II", 100, 100) + b"\x00"


def key_status(mal: int, key_wrap: int, ksq: int = 1) -> bytes:
    """g120v5: KSQ, user, key wrap algorithm, key status OK, MAC algorithm, challenge length and data."""
    challenge = bytes(range(4))
    return g120(5, struct.pack("<IHBBBH", ksq, 1, key_wrap, 1, mal, len(challenge)) + challenge)


def challenge(mal: int, csq: int = 1) -> bytes:
    """g120v1: CSQ, user, MAC algorithm, reason (critical), challenge data."""
    return g120(1, struct.pack("<IHBB", csq, 1, mal, 1) + bytes(range(4)))


def sa_conversation(mal: int, key_wrap: int, aggressive: bool = False, key_change: int | None = None) -> tuple:
    """(master to outstation, outstation to master) of a session with Secure Authentication v5: key status,
    session key change, a read, a direct operate that the outstation challenges, and optionally an aggressive
    mode request and an update key change request."""
    m, o = b"", b""
    m += request(0x20, bytes([0x78, 0x04, 0x07, 0x01]) + struct.pack("<H", 1), 0)  # g120v4 key status request
    o += response(0x83, key_status(mal, key_wrap), 0)
    m += request(0x20, g120(6, struct.pack("<IH", 1, 1) + bytes(40)), 1)  # g120v6 session key change
    o += response(0x83, key_status(mal, key_wrap, 2), 1)
    m += request(0x01, READ_CLASS0, 2)
    o += response(0x81, b"", 2)
    m += request(0x05, CROB, 3)
    o += response(0x83, challenge(mal), 3)
    m += request(0x20, g120(2, struct.pack("<IH", 1, 1) + bytes(16)), 4)  # g120v2 reply
    o += response(0x81, CROB, 4)
    if aggressive:
        m += request(0x05, bytes([0x78, 0x03, 0x07, 0x01]) + struct.pack("<IH", 2, 1) + CROB
                     + g120(9, bytes(16)), 5)  # fmt: skip
        o += response(0x81, CROB, 5)
    if key_change is not None:
        name = b"Common"
        m += request(0x20, g120(11, struct.pack("<BHH", key_change, len(name), 4) + name + bytes(4)), 6)
        o += response(0x83, g120(12, struct.pack("<IHH", 3, 1, 4) + bytes(4)), 6)
    return m, o


def plain_conversation() -> tuple:
    """A session with no Secure Authentication: a read and a direct operate."""
    return (request(0x01, READ_CLASS0, 0) + request(0x05, CROB, 1),
            response(0x81, b"", 0) + response(0x81, CROB, 1))  # fmt: skip
