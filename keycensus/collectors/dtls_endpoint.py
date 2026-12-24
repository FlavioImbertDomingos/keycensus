"""Collector: what DTLS services negotiate (TLS over UDP).

    - name: voip-and-vpn
      type: dtls
      endpoints:
        - sbc.example.com:5061             # SIP over DTLS, WebRTC gateways
        - vpn.example.com                  # OpenConnect / AnyConnect DTLS; the port defaults to 443
        - coap-gw.plant.example:5684       # CoAP over DTLS (IoT)
      timeout: 5
      probe_legacy: true                   # also offer DTLS 1.0 alone, to see whether it is still accepted
      probe_pqc: true                      # a DTLS 1.3 server on a classical group: does it take ML-KEM at all?

One `protocol` asset per endpoint (protocol DTLS, name host:port/udp): the version, cipher suite and key
exchange group a current client gets, whether the server checks the client's address first (a cookie), and
whether it still accepts DTLS 1.0. A DTLS 1.2 server's certificate is a `certificate` asset; a DTLS 1.3
server's certificate is encrypted, so it is read from a second offer of DTLS 1.2 alone when the server
still accepts that. The probe is in `dtls_probe.py`; the TLS rules apply, and the key exchange advice says
that a hybrid needs DTLS 1.3. The `network` collector uses the same code for UDP ports marked `dtls`.
"""

from __future__ import annotations

import logging

from cryptography import x509

from ..model import KIND_PROTOCOL, STATE_ACTIVE, CryptoAsset
from . import dtls_probe, tls_groups
from .base import Collector
from .x509util import certificate_fields

log = logging.getLogger(__name__)


def _parse(ep: str) -> tuple[str, int]:
    host, sep, port = ep.rpartition(":")
    if not sep or "]" in port or (host.count(":") and not host.startswith("[")):
        return ep.strip("[]"), 443
    return host.strip("[]"), int(port)


def dtls_assets(collector: Collector, host: str, port: int, info: dtls_probe.DtlsInfo, extra: dict | None = None
                ) -> list[CryptoAsset]:  # fmt: skip
    pref = info.preference
    where = f"{host}:{port}/udp"
    weak = ["DTLSv1.0"] if info.legacy and info.legacy.outcome == "selected" else []
    pq = [g for g in (pref.group, info.support.group if info.support and info.support.outcome == "selected" else None)
          if g and tls_groups.group_kind(g) in ("hybrid", "pqc")]  # fmt: skip
    kex = {"negotiated": pref.group, "negotiated_kind": tls_groups.group_kind(pref.group or ""),
           "pq_supported": sorted(set(pq)), "probe": "dtls-clienthello"} if pref.group else None  # fmt: skip
    data = {**(extra or {}), "transport": "udp", "dtls": info.to_dict(), "client_offered_tls13": True,
            "address_validation": pref.cookie, **({"key_exchange": kex} if kex else {})}  # fmt: skip
    if info.dtls12 and info.dtls12.outcome == "selected":
        data["dtls12_key_exchange"] = info.dtls12.group
    if pref.signature:
        data["server_signature"] = pref.signature
    proto = collector.asset(
        kind=KIND_PROTOCOL,
        name=where,
        native_id=where,
        protocol="DTLS",
        protocol_version=pref.version,
        cipher_suites=[dtls_probe.cipher_name(pref.cipher)] if pref.cipher is not None else [],
        weak_versions_accepted=weak,
        state=STATE_ACTIVE,
        location=where,
        key_exchange=pref.group,
        extra=data,
    )
    out = [proto]
    leaf = None
    for n, der in enumerate(info.certificates):
        try:
            fields = certificate_fields(x509.load_der_x509_certificate(der))
        except ValueError:
            continue
        fields["extra"].update({**(extra or {}), "served_by": [where], "chain_position": n,
                                **({"served_chain_of": leaf} if leaf else {})})  # fmt: skip
        leaf = leaf or fields["fingerprint_sha256"]
        out.append(collector.asset(native_id=f"{where}#{n}-{fields['fingerprint_sha256'][:16]}", location=where,
                                   hardware_backed=None, **fields))  # fmt: skip
    return out


class DtlsCollector(Collector):
    type_name = "dtls"

    def collect(self) -> list[CryptoAsset]:
        endpoints = self.opt.get("endpoints") or []
        if not endpoints:
            raise ValueError("dtls collector needs 'endpoints'")
        timeout = float(self.opt.get("timeout", 5))
        legacy = bool(self.opt.get("probe_legacy", True))
        pqc = bool(self.opt.get("probe_pqc", True))
        out: list[CryptoAsset] = []
        for ep in endpoints:
            host, port = _parse(str(ep))
            try:
                out += dtls_assets(self, host, port, dtls_probe.assess(host, port, timeout, legacy, pqc))
            except (OSError, ValueError) as exc:
                log.warning("[%s] %s:%d/udp: %s", self.name, host, port, exc)
                out.append(self.asset(kind=KIND_PROTOCOL, name=f"{host}:{port}/udp", native_id=f"{host}:{port}/udp",
                                      protocol="DTLS", state="unknown", location=f"{host}:{port}/udp",
                                      extra={"error": str(exc) or type(exc).__name__}))  # fmt: skip
        return out
