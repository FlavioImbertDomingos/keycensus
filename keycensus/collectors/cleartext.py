"""Protocols with no encryption, recognised in recorded traffic (for the capture source).

Each function looks only at the first few kilobytes of a connection, says which protocol it is, and returns
counts and yes/no answers: whether credentials crossed in the clear, whether the session moved to TLS
(STARTTLS, AUTH TLS, LDAP StartTLS), whether an HTTP request was only a redirect to HTTPS or a signed PKI
download. No payload, user name, password or community string is kept.
"""

from __future__ import annotations

import re

LIMIT = 8 * 1024  # bytes kept per direction: commands and headers, not the data that follows

HTTP_REQUEST = re.compile(rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \S+ HTTP/1\.[01]\r?\n")
HTTP_AUTH = re.compile(rb"^(?:proxy-)?authorization:\s*(basic|bearer)\b", re.I | re.M)
HTTP_STATUS = re.compile(rb"^HTTP/1\.[01] (\d{3})")
LOCATION_HTTPS = re.compile(rb"^location:\s*https://", re.I | re.M)
PKI_PATH = re.compile(rb"^(?:GET|HEAD) \S+\.(?:crl|crt|cer|der|p7c)(?:\?\S*)? HTTP", re.I)
OCSP = re.compile(rb"^content-type:\s*application/ocsp-request", re.I | re.M)
LDAP_PORTS = (389, 3268)
MODBUS_PORT = 502
MODBUS_WRITES = {5, 6, 15, 16, 22, 23}
STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"


def kind(first: bytes, from_client: bool, server_port: int) -> str | None:
    """Which plaintext protocol a TCP connection speaks, from its first payload; None for none we know."""
    if from_client and HTTP_REQUEST.match(first):
        return "HTTP"
    if len(first) >= 3 and first[0] == 0xFF and 0xFB <= first[1] <= 0xFE:
        return "Telnet"
    if not from_client and first.startswith((b"220 ", b"220-")):
        return "220"  # FTP or SMTP: the client's first command decides
    if from_client and server_port in LDAP_PORTS and _ldap_op(first) is not None:
        return "LDAP"
    if from_client and server_port == MODBUS_PORT and len(first) >= 8 and first[2:4] == b"\0\0":
        if int.from_bytes(first[4:6], "big") == len(first) - 6 or len(first) > 8:
            return "Modbus/TCP"
    return None


def _lines(stream: bytes) -> list[bytes]:
    return [ln.strip() for ln in stream[:LIMIT].split(b"\n") if ln.strip()]


def classify(proto: str, cs: bytes, sc: bytes) -> tuple[str, dict] | None:
    """(protocol, facts) for one connection, from what each side sent."""
    cs, sc = cs[:LIMIT], sc[:LIMIT]
    if proto == "HTTP":
        status = HTTP_STATUS.match(sc)
        return "HTTP", {
            "credentials": bool(HTTP_AUTH.search(cs.split(b"\r\n\r\n", 1)[0])),
            "redirect_to_https": bool(status and status.group(1) in (b"301", b"302", b"307", b"308")
                                      and LOCATION_HTTPS.search(sc.split(b"\r\n\r\n", 1)[0])),
            "pki": bool(PKI_PATH.match(cs) or OCSP.search(cs.split(b"\r\n\r\n", 1)[0])),
        }  # fmt: skip
    if proto == "Telnet":
        low = sc.lower()
        return "Telnet", {"credentials": b"password:" in low or b"login:" in low}
    if proto == "220":
        verbs = [ln.split(b" ", 1)[0].upper() for ln in _lines(cs)]
        if not verbs:
            return None
        if verbs[0] in (b"EHLO", b"HELO"):
            tls = verbs.index(b"STARTTLS") if b"STARTTLS" in verbs else len(verbs)
            before = verbs[:tls]
            return "SMTP", {"credentials": b"AUTH" in before, "upgraded": tls < len(verbs),
                            "mail_in_clear": b"MAIL" in before}  # fmt: skip
        if verbs[0] in (b"USER", b"AUTH", b"FEAT", b"SYST", b"OPTS"):
            tls = next((i for i, v in enumerate(verbs) if v == b"AUTH"), len(verbs))
            return "FTP", {"credentials": b"PASS" in verbs[:tls], "upgraded": tls < len(verbs)}
        return None
    if proto == "LDAP":
        ops = _ldap_ops(cs)
        if not ops:
            return None
        upgraded = ops[0][0] == 0x77 and STARTTLS_OID in ops[0][1]
        creds = any(op == 0x60 and _simple_password(body) for op, body in (ops[:1] if upgraded else ops))
        return "LDAP", {"credentials": creds and not upgraded, "upgraded": upgraded}
    if proto == "Modbus/TCP":
        fcs = set()
        at = 0
        while at + 8 <= len(cs):
            n = int.from_bytes(cs[at + 4 : at + 6], "big")
            fcs.add(cs[at + 7])
            at += 6 + max(n, 2)
        return "Modbus/TCP", {"writes": bool(fcs & MODBUS_WRITES)}
    return None


# ---------------------------------------------------------------- BER, as far as LDAP and SNMP need it
def _tlv(data: bytes, at: int) -> tuple[int, int, int] | None:
    """(tag, start of the value, end of the value) of the BER element at `at`."""
    if at + 2 > len(data):
        return None
    tag, n = data[at], data[at + 1]
    at += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 3 or at + k > len(data):
            return None
        n, at = int.from_bytes(data[at : at + k], "big"), at + k
    return tag, at, at + n


def _ldap_op(msg: bytes, at: int = 0) -> tuple[int, bytes, int] | None:
    """(protocol op tag, its value, end of the message) of one LDAPMessage."""
    outer = _tlv(msg, at)
    if not outer or outer[0] != 0x30:
        return None
    mid = _tlv(msg, outer[1])
    if not mid or mid[0] != 0x02:
        return None
    op = _tlv(msg, mid[2])
    if not op or not 0x60 <= op[0] <= 0x78:
        return None
    return op[0], msg[op[1] : op[2]], outer[2]


def _ldap_ops(stream: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at < len(stream) and len(out) < 16:
        got = _ldap_op(stream, at)
        if not got:
            break
        out.append(got[:2])
        at = got[2]
    return out


def _simple_password(bind: bytes) -> bool:
    """Does a BindRequest carry a non-empty simple password ([0] after the version and the name)?"""
    version = _tlv(bind, 0)
    name = version and _tlv(bind, version[2])
    auth = name and _tlv(bind, name[2])
    return bool(auth and auth[0] == 0x80 and auth[2] > auth[1])


def snmp_version(data: bytes) -> str | None:
    """'v1' or 'v2c' for an SNMP message that carries a community string; None otherwise (v3 included)."""
    outer = _tlv(data, 0)
    if not outer or outer[0] != 0x30:
        return None
    ver = _tlv(data, outer[1])
    if not ver or ver[0] != 0x02 or ver[2] - ver[1] != 1:
        return None
    community = _tlv(data, ver[2])
    if not community or community[0] != 0x04:
        return None
    return {0: "v1", 1: "v2c"}.get(data[ver[1]])
