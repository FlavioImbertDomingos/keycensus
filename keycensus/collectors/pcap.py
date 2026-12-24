"""Read packets from pcap and pcapng files, without a capture library.

Only what the `capture` source needs: each packet's time, addresses, ports, TCP flags and sequence number,
and its TCP or UDP payload. Link layers: Ethernet (with 802.1Q and QinQ tags), Linux cooked capture (SLL and
SLL2), BSD loopback, and raw IP. Files may be gzip-compressed. Fragmented IP packets are skipped: handshakes
that matter fit in unfragmented segments and datagrams.
"""

from __future__ import annotations

import gzip
import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"

LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_LOOP, LINK_SLL, LINK_IPV4, LINK_IPV6, LINK_SLL2 = (
    0,
    1,
    101,
    108,
    113,
    228,
    229,
    276,
)
LINK_RAW_OLD = (12, 14)  # DLT_RAW on some BSDs and OpenBSD
TCP, UDP = 6, 17
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: int  # 6 TCP, 17 UDP
    sport: int
    dport: int
    payload: bytes
    flags: int = 0  # TCP flags
    seq: int = 0  # TCP sequence number


def looks_like_capture(head: bytes) -> bool:
    if head[:2] == b"\x1f\x8b":
        try:
            head = gzip.decompress(head)[:4]
        except (OSError, EOFError):
            return True  # a truncated gzip header says nothing either way; let the reader decide
    return head[:4] in PCAP_MAGIC or head[:4] == PCAPNG_SHB


def _open(path: Path) -> BinaryIO:
    f = path.open("rb")
    if f.read(2) == b"\x1f\x8b":
        f.close()
        return gzip.open(path, "rb")  # type: ignore[return-value]
    f.seek(0)
    return f


def frames(path: Path) -> Iterator[tuple[int, float, bytes]]:
    """(link type, timestamp, frame bytes) for each packet in a pcap or pcapng file."""
    with _open(path) as f:
        magic = f.read(4)
        if magic in PCAP_MAGIC:
            yield from _pcap(f, magic)
        elif magic == PCAPNG_SHB:
            yield from _pcapng(f)
        else:
            raise ValueError("not a pcap or pcapng file")


def _pcap(f: BinaryIO, magic: bytes) -> Iterator[tuple[int, float, bytes]]:
    end, unit = PCAP_MAGIC[magic]
    head = f.read(20)
    if len(head) < 20:
        raise ValueError("truncated pcap header")
    linktype = struct.unpack(end + "I", head[16:20])[0] & 0x0FFFFFFF
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(end + "IIII", rec)
        data = f.read(incl)
        if len(data) < incl:
            return  # a capture cut off mid-packet: keep what came before
        yield linktype, sec + frac * unit, data


def _pcapng(f: BinaryIO) -> Iterator[tuple[int, float, bytes]]:
    f.seek(0)
    end = "<"
    ifaces: list[tuple[int, float]] = []
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        if head[:4] == PCAPNG_SHB:
            bom = f.read(4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            length = struct.unpack(end + "I", head[4:8])[0]
            f.read(length - 12)
            ifaces = []
            continue
        btype, length = struct.unpack(end + "II", head)
        if length < 12:
            raise ValueError("damaged pcapng block")
        body = f.read(length - 8)
        if len(body) < length - 8:
            return
        body = body[:-4]
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(end + "H", body[:2])[0]
            ifaces.append((linktype, _tsresol(body[8:], end)))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            iface, hi, lo, cap, _orig = struct.unpack(end + "IIIII", body[:20])
            if iface < len(ifaces):
                linktype, unit = ifaces[iface]
                yield linktype, ((hi << 32) | lo) * unit, body[20 : 20 + cap]
        elif btype == 3 and ifaces:  # Simple Packet Block: interface 0, no timestamp
            yield ifaces[0][0], 0.0, body[4:]


def _tsresol(opts: bytes, end: str) -> float:
    p = 0
    while p + 4 <= len(opts):
        code, olen = struct.unpack(end + "HH", opts[p : p + 4])
        if code == 0:
            break
        if code == 9 and olen >= 1:
            v = opts[p + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0**-v
        p += 4 + ((olen + 3) & ~3)
    return 1e-6


def _ip_of(linktype: int, frame: bytes) -> bytes | None:
    """The IP packet inside a frame, or None for anything else (ARP, LLDP...)."""
    if linktype == LINK_ETHERNET:
        p, etype = 14, struct.unpack("!H", frame[12:14])[0] if len(frame) >= 14 else 0
        while etype in (0x8100, 0x88A8, 0x9100) and len(frame) >= p + 4:
            etype = struct.unpack("!H", frame[p + 2 : p + 4])[0]
            p += 4
        return frame[p:] if etype in (0x0800, 0x86DD) else None
    if linktype == LINK_SLL:
        return frame[16:] if len(frame) >= 16 and frame[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype == LINK_SLL2:
        return frame[20:] if len(frame) >= 20 and frame[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype in (LINK_NULL, LINK_LOOP):
        return frame[4:]
    if linktype in (LINK_RAW, LINK_IPV4, LINK_IPV6, *LINK_RAW_OLD):
        return frame
    return None


def _transport(ip: bytes) -> tuple[str, str, int, bytes] | None:
    if not ip:
        return None
    version = ip[0] >> 4
    if version == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        frag = struct.unpack("!H", ip[6:8])[0]
        if frag & 0x3FFF:  # more fragments, or not the first one
            return None
        end = min(len(ip), total) if total else len(ip)
        return (str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])), ip[9], ip[ihl:end])
    if version == 6 and len(ip) >= 40:
        nxt, p = ip[6], 40
        plen = struct.unpack("!H", ip[4:6])[0]
        end = min(len(ip), 40 + plen) if plen else len(ip)
        while nxt in (0, 43, 60) and p + 8 <= end:  # hop-by-hop, routing, destination options
            nxt, p = ip[p], p + (ip[p + 1] + 1) * 8
        if nxt == 44:  # fragment header
            return None
        return (str(ipaddress.IPv6Address(ip[8:24])), str(ipaddress.IPv6Address(ip[24:40])), nxt, ip[p:end])
    return None


def packets(path: Path) -> Iterator[Packet]:
    """The TCP and UDP packets in a capture file, in file order."""
    for linktype, ts, frame in frames(path):
        ip = _ip_of(linktype, frame)
        t = _transport(ip) if ip is not None else None
        if t is None:
            continue
        src, dst, proto, seg = t
        if proto == TCP and len(seg) >= 20:
            sport, dport, seq = struct.unpack("!HHI", seg[:8])
            off = (seg[12] >> 4) * 4
            yield Packet(ts, src, dst, TCP, sport, dport, seg[off:], seg[13], seq)
        elif proto == UDP and len(seg) >= 8:
            sport, dport, ulen = struct.unpack("!HHH", seg[:6])
            yield Packet(ts, src, dst, UDP, sport, dport, seg[8 : ulen if ulen >= 8 else len(seg)])
