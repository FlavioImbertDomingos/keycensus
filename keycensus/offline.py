"""Offline mode: a scan that cannot open a network connection, for air-gapped and restricted hosts.

    keycensus scan --offline -c keycensus.yml -o out

Two layers:

1. Before anything runs, the config is checked. Only sources that read local files are allowed: `pem`
   and `files`, `code`, `voltage` with `file:` and `adcs` with `exports:` and no `ldap_url`. A source
   that talks to a server (an HSM, a KMS, Vault, TLS and SSH endpoints, CT logs, Kubernetes), a secret
   kept in a secret store (`*_vault`, `*_aws_secret` ...) and an RFC 3161 timestamp are refused, with
   the reason. `pkcs11` is refused because a network HSM's client library opens its own connections,
   which no check inside Python can see.
2. While the scan runs, every IPv4 and IPv6 connection and every DNS lookup made through Python's
   socket module raises an error instead. Local (AF_UNIX) sockets still work.

Layer 2 is a safety net, not the proof: the proof is running the scan in a network namespace with no
interfaces (`unshare -n`) under `strace`, which is what CI does on every change (see docs/OFFLINE.md).
"""

from __future__ import annotations

import socket
import threading
from typing import Any

from .config import Config

LOCAL_TYPES = {"pem", "files", "code", "keychain", "capture", "dependencies", "cbom", "terraform"}
STORE_SUFFIXES = ("_vault", "_aws_secret", "_azure_secret", "_gcp_secret")


class OfflineError(OSError):
    """A network connection attempted in offline mode."""


def problems(config: Config) -> list[str]:
    """Why this config cannot run offline: one line per source or setting. Empty: it can."""
    out: list[str] = []
    for src in config.sources:
        opt: dict[str, Any] = src.options
        if src.type in LOCAL_TYPES:
            pass
        elif src.type == "voltage" and opt.get("file") and not opt.get("url"):
            pass
        elif src.type == "crypto-libs" and not opt.get("images"):
            pass  # files and saved image archives; `images:` asks docker, which may pull from a registry
        elif src.type == "windows-certstore":
            pass  # PowerShell on this host, or a from_file export
        elif src.type == "crypto-libs":
            out.append(
                f"source {src.name}: crypto-libs with images: runs docker, which may contact a registry; "
                "use image_archives: offline"
            )
        elif src.type == "adcs" and opt.get("exports") and not opt.get("ldap_url"):
            pass
        elif src.type == "voltage":
            out.append(f"source {src.name}: voltage reads its export over HTTP; use `file:` offline")
        elif src.type == "adcs":
            out.append(f"source {src.name}: adcs with ldap_url talks to a domain controller; use only `exports:`")
        else:
            out.append(f"source {src.name}: type {src.type} talks to a server over the network")
        for key in _store_refs(opt):
            out.append(f"source {src.name}: {key} reads a secret store over the network; use *_env or *_file")
    for key in _store_refs(config.signing or {}):
        out.append(f"signing: {key} reads a secret store over the network; use private_key_file")
    if ((config.signing or {}).get("timestamp") or {}).get("urls"):
        out.append("signing.timestamp asks a timestamp authority over the network; remove it for offline scans")
    return out


def _store_refs(opt: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(opt, dict):
        for k, v in opt.items():
            if isinstance(k, str) and k.endswith(STORE_SUFFIXES):
                found.append(prefix + k)
            found += _store_refs(v, f"{prefix}{k}.")
    elif isinstance(opt, list):
        for i, v in enumerate(opt):
            found += _store_refs(v, f"{prefix}{i}.")
    return found


class Guard:
    """Blocks IPv4/IPv6 connections and DNS lookups through Python's socket module while active."""

    _lock = threading.Lock()

    def __init__(self) -> None:
        self.refused: list[str] = []
        self._saved: dict[str, Any] = {}

    def _refuse(self, what: str):
        self.refused.append(what)
        raise OfflineError(f"offline mode: keycensus refused a network connection ({what})")

    def __enter__(self) -> Guard:
        guard = self
        orig_connect = socket.socket.connect
        orig_connect_ex = socket.socket.connect_ex
        orig_sendto = socket.socket.sendto

        def connect(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._refuse(f"connect to {address}")
            return orig_connect(sock, address)

        def connect_ex(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._refuse(f"connect to {address}")
            return orig_connect_ex(sock, address)

        def sendto(sock, data, *args):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                guard._refuse(f"datagram to {args[-1] if args else '?'}")
            return orig_sendto(sock, data, *args)

        def getaddrinfo(host, *args, **kwargs):
            guard._refuse(f"DNS lookup of {host}")

        def gethostbyname(host):
            guard._refuse(f"DNS lookup of {host}")

        with self._lock:
            self._saved = {
                "connect": orig_connect, "connect_ex": orig_connect_ex, "sendto": orig_sendto,
                "getaddrinfo": socket.getaddrinfo, "gethostbyname": socket.gethostbyname,
            }  # fmt: skip
            socket.socket.connect = connect
            socket.socket.connect_ex = connect_ex
            socket.socket.sendto = sendto
            socket.getaddrinfo = getaddrinfo
            socket.gethostbyname = gethostbyname
        return self

    def __exit__(self, *exc) -> None:
        with self._lock:
            socket.socket.connect = self._saved["connect"]
            socket.socket.connect_ex = self._saved["connect_ex"]
            socket.socket.sendto = self._saved["sendto"]
            socket.getaddrinfo = self._saved["getaddrinfo"]
            socket.gethostbyname = self._saved["gethostbyname"]
