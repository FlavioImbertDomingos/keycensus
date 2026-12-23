"""Collector: what listed OPC UA servers accept, from their endpoint list.

    - name: plant-opcua
      type: opcua
      endpoints: ["plc-gw.plant.example", "10.40.2.15:4841", "opc.tcp://historian:4840/UA/Server"]
      timeout: 5

Every OPC UA server tells any client which security policies and modes it accepts, which kinds of user
sign-in, and its application instance certificate, through GetEndpoints on a channel opened with no security.
That is all this collector asks for (see `opcua_probe.py`): no session is created, nothing is signed in, no
node is read or written. One `protocol` asset per server, with every endpoint in `extra.opcua`, and one
`certificate` asset per distinct server certificate. `key_exchange` is how the session keys of the
endpoint a careful client would pick are agreed (RSA-OAEP for the RSA policies, ECDH for the ECC ones).
The `network` collector uses the same code for ports marked `opcua`.
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from cryptography import x509

from ..model import KIND_PROTOCOL, STATE_ACTIVE, CryptoAsset
from . import opcua_probe
from .base import Collector
from .x509util import certificate_fields

log = logging.getLogger(__name__)


def _parse(ep: str) -> tuple[str, int, str | None]:
    """'host', 'host:port' or 'opc.tcp://host:port/path' -> (host, port, url to send or None)."""
    if ep.startswith("opc.tcp://"):
        u = urlsplit(ep)
        return u.hostname or "", u.port or 4840, ep
    host, sep, port = ep.rpartition(":")
    if not sep or "]" in port or (host.count(":") and not host.startswith("[")):
        return ep.strip("[]"), 4840, None
    return host.strip("[]"), int(port), None


def findings_view(info: opcua_probe.ServerInfo) -> dict:
    """What the rules read: offered policies by state, and sign-ins that would cross the wire unprotected."""
    eps = info.endpoints
    deprecated = sorted({e.security_policy for e in eps if opcua_probe.POLICIES.get(e.security_policy, (0, 0))[1]})
    unsecured = [e for e in eps if e.security_mode == "None" or e.security_policy == "None"]
    cleartext = sorted({t.type for e in unsecured for t in e.user_tokens
                        if t.type in ("UserName", "IssuedToken") and t.security_policy in ("", "None")})  # fmt: skip
    return {
        "no_security": bool(unsecured),
        "anonymous_without_security": any(t.type == "Anonymous" for e in unsecured for t in e.user_tokens),
        "deprecated_policies": deprecated,
        "cleartext_sign_in": cleartext,
        "sign_only": sorted({e.security_policy for e in eps if e.security_mode == "Sign"}),
        "unknown_policies": sorted({e.security_policy for e in eps if e.security_policy not in opcua_probe.POLICIES}),
    }


def opcua_assets(collector: Collector, host: str, port: int, info: opcua_probe.ServerInfo,
                 extra: dict | None = None) -> list[CryptoAsset]:  # fmt: skip
    best = info.best()
    offered = []
    for e in info.endpoints:
        label = e.security_policy if e.security_policy == "None" else f"{e.security_policy} {e.security_mode}"
        if label not in offered:
            offered.append(label)
    view = findings_view(info)
    proto = collector.asset(
        kind=KIND_PROTOCOL,
        name=f"{host}:{port}",
        native_id=f"{host}:{port}",
        protocol="OPC UA",
        protocol_version="UA TCP",
        state=STATE_ACTIVE,
        location=(info.endpoints[0].url if info.endpoints else f"opc.tcp://{host}:{port}"),
        key_exchange=info.key_exchange(),
        cipher_suites=offered,
        extra={**(extra or {}), "opcua": {**info.to_dict(), **view,
                                          "best": f"{best.security_policy} {best.security_mode}" if best else None},
               "key_exchange": {"negotiated": info.key_exchange(), "pq_supported": [], "probe": "get-endpoints"}},
    )  # fmt: skip
    out = [proto]
    seen: set[str] = set()
    for e in info.endpoints:
        if not e.certificate:
            continue
        try:
            fields = certificate_fields(x509.load_der_x509_certificate(e.certificate))
        except ValueError as exc:
            log.info("[%s] %s:%d: server certificate does not parse: %s", collector.name, host, port, exc)
            continue
        fp = fields["fingerprint_sha256"]
        if fp in seen:
            continue
        seen.add(fp)
        fields["extra"].update({**(extra or {}), "service": "opcua", "application_uri": info.application_uri,
                                "policies": sorted({x.security_policy for x in info.endpoints
                                                    if x.certificate == e.certificate})})  # fmt: skip
        out.append(collector.asset(native_id=f"{host}:{port}#{fp[:16]}", location=f"{host}:{port}",
                                   hardware_backed=None, **fields))  # fmt: skip
    return out


class OpcUaCollector(Collector):
    type_name = "opcua"

    def collect(self) -> list[CryptoAsset]:
        endpoints = self.opt.get("endpoints") or []
        if not endpoints:
            raise ValueError("opcua collector needs 'endpoints'")
        timeout = float(self.opt.get("timeout", 5))
        out: list[CryptoAsset] = []
        for ep in endpoints:
            host, port, url = _parse(str(ep))
            try:
                out.extend(opcua_assets(self, host, port, opcua_probe.probe(host, port, timeout, url)))
            except (OSError, ValueError) as exc:
                log.warning("[%s] %s:%d: %s", self.name, host, port, exc)
                out.append(self.asset(kind=KIND_PROTOCOL, name=f"{host}:{port}", native_id=f"{host}:{port}",
                                      protocol="OPC UA", state="unknown", location=f"opc.tcp://{host}:{port}",
                                      extra={"error": str(exc)}))  # fmt: skip
        return out
