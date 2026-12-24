"""CPE 2.3 names for the products the scan identified, so findings can be matched with vulnerability data.

NCCoE SP 1800-38B (preliminary draft) lists, for network discovery, the application, operating system and
device behind each endpoint as CPE names. keycensus names a product only from evidence the scan already has,
and never from a guess about what usually runs on a port:

| Evidence | Read by | Example |
|---|---|---|
| SSH banner | `ssh`, `network`, `capture` | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` names OpenSSH 9.6p1 and Ubuntu |
| HTTP `Server` header | `tls` with `probe_http` | `nginx/1.27.3`, `Apache/2.4.62 (Debian)`, `Microsoft-IIS/10.0` |
| Device version | `f5-bigip`, `netscaler` | BIG-IP 17.1.1.3, NetScaler 14.1 build 29.72 |
| Product URI | `opcua` | `http://open62541.org` |

The vendor and product names are NVD's (the CPE dictionary), so a name here matches an NVD entry or a
Dependency-Track component. A product keycensus does not know gets no CPE rather than an invented one.
The operating system from an SSH banner is the distribution's name only (`ubuntu_linux:*`): the package
suffix says which distribution built OpenSSH, not reliably which release.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ..model import CryptoAsset

_SPECIAL = re.compile(r"([^A-Za-z0-9._\-])")


def _esc(value: str | None) -> str:
    """A CPE 2.3 formatted-string component: * for any, the value with special characters escaped."""
    if value is None or value == "" or value == "*":
        return "*"
    return _SPECIAL.sub(r"\\\1", value.strip().lower().replace(" ", "_"))


def name(part: str, vendor: str, product: str, version: str | None = None, update: str | None = None) -> str:
    return f"cpe:2.3:{part}:{_esc(vendor)}:{_esc(product)}:{_esc(version)}:{_esc(update)}:*:*:*:*:*:*"


def _hit(cpe: str, evidence: str, what: str) -> dict[str, str]:
    return {"cpe": cpe, "from": evidence, "product": what}


# ---------------------------------------------------------------- SSH banners
# software part of the banner (after SSH-2.0-) -> (vendor, product, how to read the version)
_SSH = [
    (re.compile(r"^OpenSSH_(\d+\.\d+)(p\d+)?"), "openbsd", "openssh", "OpenSSH"),
    (re.compile(r"^dropbear_(\d{4}\.\d+)"), "dropbear_ssh_project", "dropbear_ssh", "Dropbear"),
    (re.compile(r"^libssh[_-](\d+\.\d+\.\d+)"), "libssh", "libssh", "libssh"),
    (re.compile(r"^libssh2_(\d+\.\d+\.\d+)"), "libssh2", "libssh2", "libssh2"),
    (re.compile(r"^paramiko_(\d+\.\d+\.\d+)"), "paramiko", "paramiko", "Paramiko"),
    (re.compile(r"^AsyncSSH_(\d+\.\d+\.\d+)"), "asyncssh_project", "asyncssh", "AsyncSSH"),
    (re.compile(r"^Cisco-(\d+\.\d+)"), "cisco", "ios", "Cisco IOS"),  # IOS's own SSH server: names the OS only
    (re.compile(r"^ROSSSH"), "mikrotik", "routeros", "MikroTik RouterOS"),
]
_OS_SERVERS = {"ios", "routeros"}
_SSH_OS = [
    (re.compile(r"\bUbuntu\b", re.I), "canonical", "ubuntu_linux", "Ubuntu"),
    (re.compile(r"\bDebian\b", re.I), "debian", "debian_linux", "Debian"),
    (re.compile(r"\bFreeBSD\b"), "freebsd", "freebsd", "FreeBSD"),
]
_DEBIAN_RELEASE = re.compile(r"\+deb(\d{1,2})u\d+")


def from_ssh_banner(banner: str | None) -> list[dict[str, str]]:
    if not banner or not banner.startswith("SSH-"):
        return []
    soft = banner.split("-", 2)[2] if banner.count("-") >= 2 else ""
    out: list[dict[str, str]] = []
    for pattern, vendor, product, label in _SSH:
        m = pattern.match(soft)
        if not m:
            continue
        if product in _OS_SERVERS:  # the banner names an operating system, without its version
            out.append(_hit(name("o", vendor, product), "ssh banner", label))
        else:
            version = m.group(1) if m.groups() else None
            update = m.group(2) if len(m.groups()) > 1 else None
            what = f"{label} {version}{update or ''}" if version else label
            out.append(_hit(name("a", vendor, product, version, update), "ssh banner", what))
        break
    for pattern, vendor, product, label in _SSH_OS:
        if pattern.search(soft):
            release = _DEBIAN_RELEASE.search(soft) if product == "debian_linux" else None
            ver = release.group(1) if release else None  # Debian's +debNNuM suffix does name the release
            out.append(_hit(name("o", vendor, product, ver), "ssh banner", f"{label} {ver}" if ver else label))
            break
    return out


# ---------------------------------------------------------------- HTTP Server headers
_HTTP = [
    (re.compile(r"^nginx(?:/(\d+\.\d+\.\d+))?(?=$|[\s(])", re.I), "f5", "nginx", "nginx"),
    (re.compile(r"^openresty(?:/(\d+\.\d+\.\d+(?:\.\d+)?))?(?=$|[\s(])", re.I), "openresty", "openresty", "OpenResty"),
    (
        re.compile(r"^Apache(?:/(\d+\.\d+\.\d+))?(?=$|[\s(])"),
        "apache",
        "http_server",
        "Apache httpd",
    ),  # not Apache-Coyote
    (re.compile(r"^Microsoft-IIS/(\d+\.\d+)"), "microsoft", "internet_information_services", "IIS"),
    (re.compile(r"^lighttpd/(\d+\.\d+\.\d+)"), "lighttpd", "lighttpd", "lighttpd"),
    (re.compile(r"^Caddy\b"), "caddyserver", "caddy", "Caddy"),
    (re.compile(r"^envoy\b"), "envoyproxy", "envoy", "Envoy"),
    (re.compile(r"^Jetty\((\d+\.\d+\.\d+)"), "eclipse", "jetty", "Jetty"),
    (re.compile(r"^LiteSpeed\b"), "litespeedtech", "litespeed_web_server", "LiteSpeed"),
    (re.compile(r"^Kestrel\b"), "microsoft", "asp.net_core", "Kestrel"),
    (re.compile(r"^gunicorn/(\d+\.\d+\.\d+)"), "gunicorn", "gunicorn", "Gunicorn"),
    (re.compile(r"^Python/[\d.]+ aiohttp/(\d+\.\d+\.\d+)"), "aiohttp", "aiohttp", "aiohttp"),
    (re.compile(r"^Werkzeug/(\d+\.\d+\.\d+)"), "palletsprojects", "werkzeug", "Werkzeug"),
]


def from_http_server(header: str | None) -> list[dict[str, str]]:
    if not header:
        return []
    h = header.strip()
    for pattern, vendor, product, label in _HTTP:
        m = pattern.match(h)
        if m:
            version = m.group(1) if m.groups() else None  # server_tokens off: the product, without a version
            out = [_hit(name("a", vendor, product, version), "http server header",
                        f"{label} {version}" if version else label)]  # fmt: skip
            for os_pat, ov, op, ol in _SSH_OS:  # Apache/2.4.62 (Debian), nginx/1.24.0 (Ubuntu)
                if os_pat.search(h[m.end() :]):
                    out.append(_hit(name("o", ov, op), "http server header", ol))
                    break
            return out
    return []


# ---------------------------------------------------------------- devices and OT
def f5_bigip(version: str | None) -> list[dict[str, str]]:
    if not version:
        return []
    return [_hit(name("a", "f5", "big-ip_local_traffic_manager", version), "f5 sys/version", f"BIG-IP {version}")]


_NS_VERSION = re.compile(r"NS(\d+\.\d+):\s*Build\s+(\d+\.\d+)")


def netscaler(version: str | None) -> list[dict[str, str]]:
    """'NetScaler NS14.1: Build 29.72.nc, Date: ...' -> 14.1-29.72, the form NVD's version ranges use."""
    m = _NS_VERSION.search(version or "")
    if not m:
        return []
    v = f"{m.group(1)}-{m.group(2)}"
    return [_hit(name("a", "citrix", "netscaler_application_delivery_controller", v), "nitro nsversion",
                 f"NetScaler {m.group(1)} build {m.group(2)}")]  # fmt: skip


_OPCUA = [
    (re.compile(r"open62541", re.I), "open62541", "open62541", "open62541"),
    (re.compile(r"kepserverex|kepware", re.I), "ptc", "kepware_kepserverex", "KEPServerEX"),
    (re.compile(r"inductiveautomation|ignition", re.I), "inductiveautomation", "ignition", "Ignition"),
]


def opcua(product_uri: str | None, application_name: str | None = None) -> list[dict[str, str]]:
    text = f"{product_uri or ''} {application_name or ''}"
    for pattern, vendor, product, label in _OPCUA:
        if pattern.search(text):
            return [_hit(name("a", vendor, product), "opc ua product uri", label)]
    return []


# ---------------------------------------------------------------- assets
def for_asset(a: CryptoAsset) -> list[dict[str, str]]:
    ex: dict[str, Any] = a.extra or {}
    found: list[dict[str, str]] = []
    if a.protocol == "SSH":
        found += from_ssh_banner(ex.get("banner") or (ex.get("ssh") or {}).get("banner"))
    if ex.get("http_server"):
        found += from_http_server(ex["http_server"])
    if ex.get("bigip_version"):
        found += f5_bigip(ex["bigip_version"])
    if ex.get("netscaler_version"):
        found += netscaler(ex["netscaler_version"])
    ua = ex.get("opcua") or {}
    if a.protocol == "OPC UA" or ua:
        found += opcua(ua.get("product_uri") or ex.get("product_uri"), ua.get("application_name"))
    seen, out = set(), []
    for f in found:
        if f["cpe"] not in seen:
            seen.add(f["cpe"])
            out.append(f)
    return out


def annotate(assets: Iterable[CryptoAsset]) -> None:
    """Add extra.cpe (the names) and extra.cpe_evidence (where each came from) to the assets that have any."""
    for a in assets:
        hits = for_asset(a)
        if hits:
            a.extra["cpe"] = [h["cpe"] for h in hits]
            a.extra["cpe_evidence"] = hits
