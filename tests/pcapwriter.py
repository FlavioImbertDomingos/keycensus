"""Write pcap and pcapng files for the capture tests: real byte streams wrapped in TCP or UDP packets."""

from __future__ import annotations

import gzip
import ipaddress
import struct
from pathlib import Path


def _ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0, s.packed,
                           d.packed) + payload  # fmt: skip
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64, s.packed, d.packed) + payload


def tcp(src: str, sport: int, dst: str, dport: int, seq: int, flags: int, data: bytes = b"") -> bytes:
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + data
    return _ip(src, dst, 6, seg)


def udp(src: str, sport: int, dst: str, dport: int, data: bytes) -> bytes:
    return _ip(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def ethernet(ip: bytes, vlan: int | None = None) -> bytes:
    etype = b"\x08\x00" if ip[0] >> 4 == 4 else b"\x86\xdd"
    tag = b"\x81\x00" + struct.pack("!H", vlan) if vlan is not None else b""
    return b"\x02" * 6 + b"\x04" * 6 + tag + etype + ip


def sll(ip: bytes) -> bytes:
    etype = b"\x08\x00" if ip[0] >> 4 == 4 else b"\x86\xdd"
    return struct.pack("!HHH8s", 0, 1, 6, b"\x02" * 8) + etype + ip


def connection(client: tuple[str, int], server: tuple[str, int], to_server: bytes, to_client: bytes,
               mss: int = 1400, syn: bool = True, reorder: bool = False) -> list[bytes]:  # fmt: skip
    """IP packets of one TCP connection: handshake, the client's bytes, the server's bytes, FIN."""
    (c, cp), (s, sp) = client, server
    out: list[bytes] = []
    cseq, sseq = 1000, 5000
    if syn:
        out += [tcp(c, cp, s, sp, cseq - 1, 0x02), tcp(s, sp, c, cp, sseq - 1, 0x12), tcp(c, cp, s, sp, cseq, 0x10)]
    for data, (a, ap, b, bp), base in ((to_server, (c, cp, s, sp), cseq), (to_client, (s, sp, c, cp), sseq)):
        segs = [tcp(a, ap, b, bp, base + i, 0x18, data[i : i + mss]) for i in range(0, len(data), mss)]
        if reorder and len(segs) > 2:
            segs[1], segs[2] = segs[2], segs[1]
            segs.insert(1, segs[0])  # and a retransmission
        out += segs
    out.append(tcp(c, cp, s, sp, cseq + len(to_server), 0x11))
    return out


def write_pcap(path: Path, ips: list[bytes], link: str = "ethernet", vlan: int | None = None,
               compress: bool = False) -> Path:  # fmt: skip
    frames = [ethernet(p, vlan) if link == "ethernet" else sll(p) if link == "sll" else p for p in ips]
    linktype = {"ethernet": 1, "sll": 113, "raw": 101}[link]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for n, f in enumerate(frames):
        out += struct.pack("<IIII", 1798128000 + n, 0, len(f), len(f)) + f
    data = gzip.compress(out) if compress else out
    path.write_bytes(data)
    return path


def write_pcapng(path: Path, ips: list[bytes]) -> Path:
    def block(btype: int, body: bytes) -> bytes:
        body += b"\x00" * (-len(body) % 4)
        n = 12 + len(body)
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    tsresol = struct.pack("<HHB3x", 9, 1, 9) + b"\x00" * 4  # nanoseconds, then opt_endofopt
    out += block(1, struct.pack("<HHI", 1, 0, 262144) + tsresol)
    for n, p in enumerate(ips):
        f = ethernet(p)
        ts = (1798128000 + n) * 1_000_000_000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f)
    path.write_bytes(out)
    return path
