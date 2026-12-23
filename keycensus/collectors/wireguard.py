"""WireGuard configuration files: interfaces, peers and preshared keys.

WireGuard has no negotiation: every tunnel uses Curve25519 for the handshake and ChaCha20-Poly1305
for traffic, so there is nothing to probe. What an inventory needs is where the tunnels are, who
they connect to, and whether each peer adds a preshared key, which WireGuard mixes into the
handshake as a symmetric layer against harvest-now-decrypt-later. So this module reads the files
wg-quick and `wg setconf` use (`/etc/wireguard/wg0.conf` and the like):

* one `protocol` asset per file (protocol WireGuard, key exchange x25519), with the interface's
  public key, listen port and addresses, and each peer's public key, endpoint, allowed IPs and
  whether it has a preshared key;
* one `key` asset for the interface's private key, which these files hold in the clear, so the
  usual private-key file checks (who can read it, home directory, git working tree) apply.

The private key is read only to derive its public key; neither it nor any preshared key is kept.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..model import KIND_PROTOCOL, STATE_ACTIVE

_SECTION = re.compile(r"^\s*\[(Interface|Peer)\]\s*$", re.IGNORECASE | re.MULTILINE)
_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def looks_like_wireguard(data: bytes) -> bool:
    head = data[:65536]
    return b"[Interface]" in head and (b"PrivateKey" in head or b"[Peer]" in head)


def _sections(text: str) -> list[tuple[str, dict[str, list[str]]]]:
    out: list[tuple[str, dict[str, list[str]]]] = []
    current: dict[str, list[str]] | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _SECTION.match(line)
        if m:
            current = {}
            out.append((m.group(1).capitalize(), current))
            continue
        if current is None or "=" not in line:
            continue
        k, _, v = line.partition("=")
        current.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def _key32(value: str | None) -> bytes | None:
    if not value or not _KEY.match(value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


def _csv(values: list[str] | None) -> list[str]:
    return [x.strip() for v in values or [] for x in v.split(",") if x.strip()]


def _public_of(private: bytes) -> str:
    pub = x25519.X25519PrivateKey.from_private_bytes(private).public_key()
    return base64.b64encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def entries(text: str, name: str) -> list[Any]:
    """keyfiles.Entry objects for one WireGuard configuration file (empty if it is not one)."""
    from .keyfiles import Entry, _key_fields  # noqa: PLC0415 - keyfiles imports this module

    sections = _sections(text)
    iface = next((body for kind, body in sections if kind == "Interface"), None)
    if iface is None:
        return []
    ifname = name.rsplit("/", 1)[-1].removesuffix(".conf") or "wg"
    private = _key32((iface.get("privatekey") or [None])[0])
    peers = []
    for kind, body in sections:
        if kind != "Peer":
            continue
        pub = (body.get("publickey") or [None])[0]
        peers.append({
            "public_key": pub if _key32(pub) else None,
            "endpoint": (body.get("endpoint") or [None])[0],
            "allowed_ips": _csv(body.get("allowedips")),
            "preshared_key": _key32((body.get("presharedkey") or [None])[0]) is not None,
            "persistent_keepalive": (body.get("persistentkeepalive") or [None])[0],
        })  # fmt: skip
    with_psk = sum(1 for p in peers if p["preshared_key"])
    info = {
        "interface": ifname,
        "public_key": _public_of(private) if private else None,
        "listen_port": (iface.get("listenport") or [None])[0],
        "addresses": _csv(iface.get("address")),
        "peers": len(peers),
        "peers_with_preshared_key": with_psk,
        "peer_list": peers,
        "private_key_in_file": private is not None,
    }
    psk_note = f"{with_psk} of {len(peers)} peers add a preshared key" if peers else "no peers in this file"
    out = [
        Entry(
            "wireguard",
            {
                "kind": KIND_PROTOCOL,
                "name": f"WireGuard {ifname}",
                "protocol": "WireGuard",
                "protocol_version": "1",
                "key_exchange": "x25519",
                "cipher_suites": ["ChaCha20-Poly1305"],
                "state": STATE_ACTIVE,
                "extra": {"wireguard": info, "note": f"Curve25519 handshake (Noise IK); {psk_note}"},
            },
        )
    ]
    if private is not None:
        key = x25519.X25519PrivateKey.from_private_bytes(private)
        f = _key_fields(key, "private-key", f"WireGuard {ifname} private key", in_clear=True,
                        wireguard_interface=ifname)  # fmt: skip
        f["purposes"] = ["derive"]
        out.append(Entry("private-key", f))
    return out
