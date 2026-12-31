"""Collector: what listed IPsec / IKEv2 VPN gateways accept.

    - name: vpn
      type: ike
      endpoints: ["vpn.example.com", "203.0.113.10:4500"]   # UDP; port defaults to 500
      timeout: 5
      probe_weak: true          # four more IKE_SA_INIT requests: weak DH groups (two), weak ciphers, weak hashes

One `protocol` asset per gateway, from its answers to IKE_SA_INIT before any authentication (see
`ike_probe.py`): the encryption, PRF, integrity and Diffie-Hellman group it picks from a modern offer, and
whether it adds ML-KEM as an additional key exchange (RFC 9370). `key_exchange` is the group, or the group
and the ML-KEM parameter set (`curve25519+ml-kem-768`) when the gateway makes the IKE SA a hybrid. The
`network` collector uses the same code for UDP ports marked `ike`.
"""

from __future__ import annotations

import logging

from ..model import KIND_PROTOCOL, STATE_ACTIVE, CryptoAsset
from . import ike_probe
from .base import Collector

log = logging.getLogger(__name__)


def _parse(ep: str) -> tuple[str, int]:
    host, sep, port = ep.rpartition(":")
    if not sep or "]" in port or (host.count(":") and not host.startswith("[")):
        return ep.strip("[]"), 500
    return host.strip("[]"), int(port)


def ike_asset(collector: Collector, host: str, port: int, info: ike_probe.IkeInfo, extra: dict | None = None
              ) -> CryptoAsset:  # fmt: skip
    c = info.chosen
    pq = [a for a in c.additional if a.startswith("ml-kem")]
    return collector.asset(
        kind=KIND_PROTOCOL,
        name=f"{host}:{port}",
        native_id=f"{host}:{port}/udp",
        protocol="IKEv2",
        protocol_version="2",
        state=STATE_ACTIVE,
        location=f"{host}:{port}/udp",
        key_exchange=c.key_exchange,
        cipher_suites=[n for n in c.names if n not in (c.group, *c.additional)],
        extra={**(extra or {}), "ike": info.to_dict(), "weak_algorithms": info.weak_accepted,
               "key_exchange": {"negotiated": c.key_exchange, "pq_supported": [c.key_exchange] if pq else [],
                                "probe": "ike-sa-init"}},
    )  # fmt: skip


class IkeCollector(Collector):
    type_name = "ike"

    def collect(self) -> list[CryptoAsset]:
        endpoints = self.opt.get("endpoints") or []
        if not endpoints:
            raise ValueError("ike collector needs 'endpoints'")
        timeout = float(self.opt.get("timeout", 5))
        weak = bool(self.opt.get("probe_weak", True))
        out: list[CryptoAsset] = []
        for ep in endpoints:
            host, port = _parse(str(ep))
            try:
                out.append(ike_asset(self, host, port, ike_probe.probe(host, port, timeout, weak)))
            except (OSError, ValueError) as exc:
                log.warning("[%s] %s:%d/udp: %s", self.name, host, port, exc)
                out.append(self.asset(kind=KIND_PROTOCOL, name=f"{host}:{port}", native_id=f"{host}:{port}/udp",
                                      protocol="IKEv2", state="unknown", location=f"{host}:{port}/udp",
                                      extra={"error": str(exc)}))  # fmt: skip
        return out
