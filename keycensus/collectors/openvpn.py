"""OpenVPN configuration files: the tunnel's TLS settings, its keys and certificates, and its static keys.

OpenVPN wraps its TLS handshake in its own packet format, on UDP and TCP alike, so the `tls` source cannot
probe it: the configuration is where its cryptography is written down. This module reads client profiles
(`*.ovpn`) and server and client configurations (`/etc/openvpn/*.conf`, `/etc/openvpn/server/*.conf`):

* one `protocol` asset per file (protocol OpenVPN): client or server, remotes, transport, the data channel
  ciphers (`data-ciphers`, `cipher`), `auth`, `tls-version-min`, the TLS key exchange groups (`tls-groups`,
  `ecdh-curve`, `dh`), compression, and which control channel protection is used (`tls-auth`, `tls-crypt`,
  `tls-crypt-v2`). `key_exchange` is the first group in `tls-groups`; without it, the TLS library's default
  applies and the asset says so;
* the certificates and keys written inline (`<ca>`, `<cert>`, `<key>`, `<extra-certs>`) as the usual
  certificate and key assets, so the certificate and private key file rules apply;
* each static key (`<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`, `<secret>`, inline or in a file named by
  the directive) as a `key` asset (secret-key) with its use. Only a SHA-256 digest of the key is kept, so the
  same tls-crypt key shared by many client files shows up as one value.

Files named by a directive (`ca ca.crt`, `tls-crypt ta.key`) are listed in `extra.openvpn.files`; the
`files` source reads them where they are, like any key or certificate file.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any

from ..model import ALG_AES, ALG_HMAC, KIND_KEY, KIND_PROTOCOL, STATE_ACTIVE

DIRECTIVES = {
    "client", "server", "mode", "remote", "dev", "proto", "port", "ca", "cert", "key", "pkcs12", "tls-auth",
    "tls-crypt", "tls-crypt-v2", "secret", "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers",
    "auth", "tls-version-min", "tls-version-max", "tls-groups", "ecdh-curve", "dh", "tls-cipher",
    "tls-ciphersuites", "tls-client", "tls-server", "comp-lzo", "compress", "persist-key", "persist-tun",
    "remote-cert-tls", "verify-x509-name", "key-direction", "auth-user-pass", "nobind", "topology",
}  # fmt: skip
INLINE = re.compile(r"<(ca|cert|key|extra-certs|tls-auth|tls-crypt|tls-crypt-v2|secret|dh|pkcs12)>\s*\n(.*?)\n\s*</\1>",
                    re.DOTALL | re.IGNORECASE)  # fmt: skip
STATIC_KEY = re.compile(r"-----BEGIN OpenVPN (?:Static key V1|tls-crypt-v2 (?:client|server) key)-----(.*?)-----END",
                        re.DOTALL)  # fmt: skip
WEAK_DATA_CIPHERS = ("BF-", "DES", "RC2", "CAST5", "NULL", "none")
WEAK_AUTH = {"MD5", "NONE", "RSA-MD5"}
STATIC_USE = {"tls-auth": ("HMAC", "control channel authentication (tls-auth)"),
              "tls-crypt": ("AES", "control channel encryption, one key shared by every client (tls-crypt)"),
              "tls-crypt-v2": ("AES", "control channel encryption, a key per client (tls-crypt-v2)"),
              "secret": ("AES", "static-key mode: the whole tunnel on one shared key, no TLS")}  # fmt: skip


def looks_like_openvpn(data: bytes, name: str = "") -> bool:
    if name.lower().endswith(".ovpn"):
        return True
    try:
        text = data[:65536].decode("utf-8")
    except UnicodeDecodeError:
        return False
    seen = {ln.split(None, 1)[0].lower() for ln in text.splitlines()
            if ln.strip() and not ln.lstrip().startswith(("#", ";", "<", "-")) and ln.split(None, 1)}  # fmt: skip
    core = seen & {"remote", "client", "server", "dev", "tls-client", "tls-server", "mode"}
    return bool(core) and len(seen & DIRECTIVES) >= 3 and len(seen - DIRECTIVES) <= max(3, len(seen) // 2)


def _directives(text: str) -> dict[str, list[list[str]]]:
    body = INLINE.sub("", text)
    out: dict[str, list[list[str]]] = {}
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        parts = line.split()
        out.setdefault(parts[0].lower(), []).append(parts[1:])
    return out


def _first(d: dict, key: str) -> str | None:
    vals = d.get(key) or []
    return vals[-1][0] if vals and vals[-1] else None


def entries(text: str, name: str, passwords: list[str] | None = None) -> list[Any]:
    """keyfiles.Entry objects for one OpenVPN configuration file (empty if it is not one)."""
    from .keyfiles import Entry, _pem_entries  # noqa: PLC0415 - keyfiles imports this module

    d = _directives(text)
    inline = {m.group(1).lower(): m.group(2) for m in INLINE.finditer(text)}
    role = "server" if ("server" in d or _first(d, "mode") == "server" or "tls-server" in d) else "client"
    stem = name.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0] or "openvpn"
    data_ciphers = [
        c for v in d.get("data-ciphers", []) + d.get("ncp-ciphers", []) for c in ":".join(v).split(":") if c
    ]
    legacy_cipher = _first(d, "cipher")
    groups = [g for v in d.get("tls-groups", []) for g in ":".join(v).split(":") if g]
    if not groups and _first(d, "ecdh-curve"):
        groups = [_first(d, "ecdh-curve")]
    protection = next((k for k in ("tls-crypt-v2", "tls-crypt", "tls-auth") if k in d or k in inline), None)
    compress = [k for k in ("comp-lzo", "compress") if k in d and (d[k] == [[]] or (d[k][-1] and d[k][-1][0] != "no"))]
    files = {k: v[-1][0] for k in ("ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh",
                                   "secret") if (v := d.get(k)) and v[-1] and v[-1][0] != "[inline]"}  # fmt: skip
    weak = sorted({c for c in [*data_ciphers, legacy_cipher or "", _first(d, "data-ciphers-fallback") or ""]
                   if c and any(c.upper().startswith(w.upper()) for w in WEAK_DATA_CIPHERS)})  # fmt: skip
    auth = _first(d, "auth")
    tls_min = _first(d, "tls-version-min")
    info = {
        "role": role,
        "remotes": [" ".join(v) for v in d.get("remote", [])],
        "proto": _first(d, "proto") or "udp",
        "dev": _first(d, "dev"),
        "data_ciphers": data_ciphers,
        "cipher": legacy_cipher,
        "auth": auth,
        "tls_version_min": tls_min,
        "tls_groups": groups or None,
        "dh": _first(d, "dh"),
        "control_channel": protection,
        "compression": compress,
        "static_key_mode": "secret" in d or "secret" in inline,
        "files": files,
        "weak_settings": weak + ([f"auth {auth}"] if auth and auth.upper() in WEAK_AUTH else [])
        + ([f"tls-version-min {tls_min}"] if tls_min in ("1.0", "1.1") else []) + [f"{c} (VORACLE)" for c in compress]
        + (["secret (static-key mode: no TLS, no forward secrecy; removed in OpenVPN 2.7)"]
           if "secret" in d or "secret" in inline else []),
    }  # fmt: skip
    kex = groups[0] if groups else None  # static-key mode has no key exchange at all: openvpn-weak-setting says so
    groups_note = ", ".join(groups) if groups else "the TLS library's default groups (no tls-groups)"
    wrap_note = f"; control channel wrapped by {protection}" if protection else "; control channel not wrapped"
    note = f"TLS key exchange: {groups_note}{wrap_note}"
    out = [Entry("openvpn", {
        "kind": KIND_PROTOCOL,
        "name": f"OpenVPN {stem} ({role})",
        "protocol": "OpenVPN",
        "protocol_version": "2",
        "key_exchange": kex,
        "cipher_suites": data_ciphers or ([legacy_cipher] if legacy_cipher else []),
        "state": STATE_ACTIVE,
        "extra": {"openvpn": info, "note": note, **({} if groups or info["static_key_mode"] else
                                                    {"key_exchange_library_default": True})},
    })]  # fmt: skip
    for kind in ("ca", "cert", "key", "extra-certs"):
        if kind in inline:
            for e in _pem_entries(inline[kind].encode(), f"{name}<{kind}>", list(passwords or [])):
                e.sub = f"{kind}-{e.sub}"
                e.fields.setdefault("extra", {})["openvpn_block"] = kind
                out.append(e)
    for kind, block in inline.items():
        if kind not in STATIC_USE:
            continue
        m = STATIC_KEY.search(block)
        if not m:
            continue
        out.append(static_key_entry(kind, m.group(1), f"OpenVPN {stem} {kind} key"))
    return out


def static_key_entry(kind: str, body: str, label: str) -> Any:
    from .keyfiles import Entry  # noqa: PLC0415

    alg, use = STATIC_USE.get(kind, ("AES", "an OpenVPN static key"))
    digest = hashlib.sha256("".join(body.split()).encode()).hexdigest()  # never the key itself
    return Entry(f"static-{kind}", {
            "kind": KIND_KEY,
            "name": label,
            "algorithm": ALG_HMAC if alg == "HMAC" else ALG_AES,
            "key_size": 256,
            "key_type": "secret-key",
            "purposes": ["mac"] if alg == "HMAC" else ["encrypt", "decrypt"],
            "state": STATE_ACTIVE,
            "exportable": True,
            "hardware_backed": False,
            "extra": {"in_clear": True, "openvpn_static_key": kind, "use": use, "static_key_sha256": digest},
        })  # fmt: skip


def static_key_file(data: bytes, name: str) -> list[Any]:
    """A key file such as ta.key (`openvpn --genkey`): the static key in it, its use guessed from the label."""
    text = data.decode("utf-8", "replace")
    out = []
    for m in STATIC_KEY.finditer(text):
        head = text[max(0, m.start()) : m.start() + 60]
        kind = "tls-crypt-v2" if "tls-crypt-v2" in head else "tls-auth"  # V1 keys serve tls-auth and tls-crypt alike
        stem = name.replace("\\", "/").rsplit("/", 1)[-1]
        out.append(static_key_entry(kind, m.group(1), f"OpenVPN static key {stem}"))
        if kind == "tls-auth":
            out[-1].fields["extra"]["use"] = "an OpenVPN static key (tls-auth or tls-crypt: the configuration says)"
    return out


# ---------------------------------------------------------------- on the wire (for the capture source)
# The first byte of every OpenVPN packet: opcode in the high five bits, key id in the low three.
P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_SERVER_V2, P_CONTROL_V1 = 7, 8, 4
P_CONTROL_HARD_RESET_CLIENT_V3, P_CONTROL_WKC_V1 = 10, 11
CLIENT_RESETS = (P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_CLIENT_V3)
TLS_AUTH_HMAC = (20, 32, 48, 64, 16)  # SHA-1 (the default), SHA-256, SHA-384, SHA-512, MD5


def _counter_and_time(data: bytes, at: int, ts: float | None, any_pid: bool = False) -> bool:
    """A replay packet id (1 in a first packet) followed by a Unix time close to the capture's.

    OpenVPN 2.6 sets flag bits in the high byte of a tls-crypt-v2 client's first packet id, hence `any_pid`.
    """
    if len(data) < at + 8:
        return False
    pid, when = struct.unpack(">II", data[at : at + 8])
    return (any_pid or 0 < pid < 64) and (ts is None or abs(when - ts) < 2 * 86400)


def wire_reset(data: bytes, ts: float | None) -> tuple[str, int] | None:
    """(control channel protection, HMAC length) if `data` is an OpenVPN client's first packet, else None.

    No protection: opcode, session id, an empty ACK list and packet id 0. `tls-auth` puts an HMAC, a packet id
    and a time before the ACK list; `tls-crypt` puts the packet id and time first and encrypts the rest, and
    `tls-crypt-v2` uses its own opcode.
    """
    if len(data) < 14 or data[0] >> 3 not in CLIENT_RESETS:
        return None
    if data[0] >> 3 == P_CONTROL_HARD_RESET_CLIENT_V3:
        return ("tls-crypt-v2", 0) if _counter_and_time(data, 9, ts, any_pid=True) else None
    if data[9] == 0 and data[10:14] == b"\0\0\0\0":
        return "none", 0
    if _counter_and_time(data, 9, ts) and len(data) >= 9 + 8 + 32:
        return "tls-crypt", 0
    for h in TLS_AUTH_HMAC:
        if _counter_and_time(data, 9 + h, ts) and len(data) >= 9 + h + 8 + 1 + 4 and data[9 + h + 8] == 0:
            return "tls-auth", h
    return None


def control_payload(data: bytes, wrap: str, hmac_len: int) -> tuple[int, bytes] | None:
    """(message packet id, TLS bytes) of a P_CONTROL_V1 packet, when the TLS in it is readable."""
    if not data or data[0] >> 3 != P_CONTROL_V1 or wrap not in ("none", "tls-auth"):
        return None
    at = 9 if wrap == "none" else 9 + hmac_len + 8
    if len(data) < at + 1:
        return None
    acks = data[at]
    at += 1 + 4 * acks + (8 if acks else 0)
    if len(data) < at + 4:
        return None
    return struct.unpack(">I", data[at : at + 4])[0], data[at + 4 :]
