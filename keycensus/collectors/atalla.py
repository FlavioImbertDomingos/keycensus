"""Collector: Utimaco Atalla payment HSMs (AT1000, Ax160) over the host port, and the AKB key inventory.

    - name: atalla-auth-prod
      type: atalla
      hsms:                                       # one fleet: units that must hold the same MFK
        - {name: phx-hsm-01, host: 10.20.0.11}
        - {name: phx-hsm-02, host: 10.20.0.12}
        - {name: dal-hsm-01, host: 10.30.0.11, port: 7000}
      tls: true                                   # host port over TLS 1.2+ (recommended)
      ca_file: /etc/keycensus/atalla-ca.pem
      client_cert: /etc/keycensus/atalla-client.pem   # if the host port asks for one
      client_key: /etc/keycensus/atalla-client.key
      expect_mfk_check: 08D7B4                    # check digits on the MFK ceremony record
      mfk_algorithm: 3DES                         # 3DES (default) or AES-256: the ceremony record says which
      key_inventory: /secure/atalla-keys.yml      # optional: the AKBs your key database holds
      reconcile: true                             # check each inventory AKB on each unit with 7E

An Atalla keeps one key inside: the MFK. Every working key (PIN, MAC, card verification, KEK) lives
outside, in the application's database, as an AKB (Atalla Key Block) encrypted under the MFK. So this
collector reads two things:

1. Each HSM, on one short connection to the host port, with read-only commands:
   `9A ID` (product, software, serial), `9A KEY` (MFK and pending MFK check digits) and `9A CRYPTO`
   (self test). The host port has no login: the security policy loaded from the SCA decides which
   commands a client may send, so it must allow these. With TLS, the host port's server certificate is
   reported too. Each unit's MFK becomes a key asset (hardware-backed, never exportable), and a loaded
   pending MFK a second one, in pre-activation.
2. With `key_inventory`, each AKB in the file becomes a key asset: name, usage from the AKB header,
   recorded check digits and whatever else the file carries (owner, partner). With `reconcile: true` each
   AKB is sent to every unit with `7E` (key check digits: it opens the AKB inside the HSM and returns only
   the check digits) and the result recorded per unit: ok, mismatch (wrong check digits) or rejected (the
   AKB does not open under that unit's MFK).

The inventory file is the atalla-hsm-toolkit's format: a YAML or JSON list of
`{name, akb, check_digits}` plus anything you track (owner, partner, usage, ticket). AKBs are encrypted
under the MFK, but keep the file as sensitive as the database it came from.

Findings the policy raises from this: `hsm-mfk-mismatch` (units in one fleet on different MFKs, or an
MFK that differs from the ceremony record), `hsm-pending-mfk` (a pending MFK left loaded),
`hsm-self-test-failed`, `working-key-not-reconciled`, and the usual algorithm grading (a 3DES MFK or
working key is graded by the policy pack).

What is assumed: the framing (`<CMD#field#...#>`, the reply code is the command with its first character
raised by one, errors as `<00#TTFF#>`) is Utimaco's. The field layout of the `9A` replies and the AKB
header positions are the atalla-hsm-toolkit's reading of public material, tested against its mock HSM,
not yet a real unit; see QUALIFICATION.md. Only the AKB header's first two characters (version, key
usage) are interpreted; the rest is kept as written.
"""

from __future__ import annotations

import json
import logging
import socket
import ssl
from collections import Counter
from pathlib import Path
from typing import Any

import yaml
from cryptography import x509

from ..model import (
    ALG_3DES,
    ALG_AES,
    ALG_UNKNOWN,
    KIND_KEY,
    STATE_ACTIVE,
    STATE_PRE_ACTIVATION,
    STATE_UNKNOWN,
    CryptoAsset,
)
from .base import Collector, gap_kind
from .x509util import certificate_fields

log = logging.getLogger(__name__)

# Key usage, the AKB header's second character, as the atalla-hsm-toolkit reads it
USAGES = {
    "P": ("PIN encryption key", ["encrypt", "decrypt"]),
    "M": ("MAC key", ["mac"]),
    "K": ("key-encrypting key", ["wrap", "unwrap"]),
    "D": ("data encryption key", ["encrypt", "decrypt"]),
    "C": ("card verification key (CVV/CSC)", ["verify"]),
    "V": ("PIN verification key", ["verify"]),
    "E": ("EMV master key", ["derive"]),
    "G": ("key generation key", ["derive"]),
    "I": ("initial key (DUKPT)", ["derive"]),
}
MFK_ALGORITHMS = {"3DES": (ALG_3DES, 168), "TDEA": (ALG_3DES, 168), "AES-256": (ALG_AES, 256), "AES": (ALG_AES, 256)}


class AtallaError(Exception):
    """Transport or framing problem: the host port could not be talked to."""


class AtallaCommandError(Exception):
    def __init__(self, command: str, code: str):
        super().__init__(f"command {command} returned error {code}")
        self.command, self.code = command, code


def response_code(cmd: str) -> str:
    first = cmd[0].upper()
    return ("A" if first == "9" else chr(ord(first) + 1)) + cmd[1:].upper()


def parse_reply(cmd: str, text: str) -> list[str]:
    text = text.strip()
    if not (text.startswith("<") and text.endswith(">")):
        raise AtallaError(f"malformed reply to {cmd}: {text[:60]!r}")
    fields = text[1:-1].split("#")
    if fields and fields[-1] == "":
        fields = fields[:-1]
    if fields[0] == "00":
        raise AtallaCommandError(cmd, fields[1] if len(fields) > 1 else "????")
    if fields[0].upper() != response_code(cmd):
        raise AtallaError(f"reply {fields[0]} does not answer command {cmd}")
    return fields[1:]


def check_matches(expected: str | None, actual: str | None) -> bool:
    """Ceremony records keep 4 or 6 hex digits: compare on the shorter length, at least 4."""
    e, a = (expected or "").strip().upper(), (actual or "").strip().upper()
    n = min(len(e), len(a))
    return n >= 4 and e[:n] == a[:n]


def akb_header(akb: str) -> str:
    return str(akb).split(",", 1)[0].strip().upper()[:8]


class HostPort:
    """One short connection to one HSM's host port."""

    def __init__(self, host: str, port: int, timeout: float, tls: ssl.SSLContext | None):
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            self.sock = tls.wrap_socket(sock, server_hostname=host) if tls else sock
        except (OSError, ssl.SSLError) as exc:
            raise AtallaError(f"connect {host}:{port}: {exc}") from exc
        self.timeout = timeout

    def command(self, cmd: str, *fields: str) -> list[str]:
        try:
            self.sock.settimeout(self.timeout)
            self.sock.sendall(("<" + "#".join((cmd, *fields)) + "#>").encode("ascii"))
            buf = b""
            while not buf.rstrip().endswith(b">"):
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise AtallaError(f"{cmd}: connection closed mid-reply")
                buf += chunk
        except (OSError, ssl.SSLError) as exc:
            raise AtallaError(f"{cmd}: {exc}") from exc
        return parse_reply(cmd, buf.decode("ascii", errors="replace"))

    def peer_certificate(self) -> x509.Certificate | None:
        if isinstance(self.sock, ssl.SSLSocket):
            der = self.sock.getpeercert(binary_form=True)
            return x509.load_der_x509_certificate(der) if der else None
        return None

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class AtallaCollector(Collector):
    type_name = "atalla"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.hsms = [h if isinstance(h, dict) else self._host_port(str(h)) for h in self.opt.get("hsms") or []]
        if not self.hsms:
            raise ValueError(f"[{self.name}] hsms: list at least one HSM ({{name, host, port}})")
        self.timeout = float(self.opt.get("timeout", 10))
        alg = str(self.opt.get("mfk_algorithm", "3DES")).upper()
        if alg not in MFK_ALGORITHMS:
            raise ValueError(f"[{self.name}] mfk_algorithm must be 3DES or AES-256, not {alg}")
        self.mfk_alg = MFK_ALGORITHMS[alg]
        self.expect = str(self.opt["expect_mfk_check"]) if self.opt.get("expect_mfk_check") else None

    @staticmethod
    def _host_port(text: str) -> dict[str, Any]:
        """`host` or `host:port`, as `keycensus init` writes them."""
        host, sep, port = text.rpartition(":")
        return {"host": host, "port": int(port)} if sep and port.isdigit() else {"host": text}

    def _tls(self) -> ssl.SSLContext | None:
        if not self.opt.get("tls"):
            return None
        ctx = ssl.create_default_context(cafile=self.opt.get("ca_file"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.opt.get("verify_tls") is False:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if self.opt.get("client_cert"):
            ctx.load_cert_chain(self.opt["client_cert"], self.opt.get("client_key"))
        return ctx

    def _inventory(self) -> list[dict[str, Any]]:
        path = self.opt.get("key_inventory")
        if not path:
            return []
        text = Path(path).expanduser().read_text(encoding="utf-8")
        data = json.loads(text) if str(path).endswith(".json") else yaml.safe_load(text)
        if isinstance(data, dict):
            data = data.get("keys") or []
        keys = [k for k in data or [] if isinstance(k, dict) and k.get("akb")]
        self.coverage.expect("inventory", len(keys))
        return keys

    # ------------------------------------------------------------ collect
    def collect(self) -> list[CryptoAsset]:
        tls = self._tls()
        inventory = self._inventory()
        reconcile = bool(self.opt.get("reconcile", True)) and bool(inventory)
        self.coverage.expect("hsms", len(self.hsms))
        units: list[dict[str, Any]] = []
        for h in self.hsms:
            name = str(h.get("name") or h["host"])
            try:
                units.append(self._read_unit(name, h, tls, inventory if reconcile else []))
                self.coverage.ok("hsms")
            except (AtallaError, AtallaCommandError, ssl.SSLError, OSError) as exc:
                log.warning("[%s] %s: %s", self.name, name, exc)
                self.coverage.gap("hsms", name, str(exc), gap_kind(exc))
        if not units:
            raise RuntimeError(f"no HSM answered: {'; '.join(g for g in self.coverage.gap_ids)}")

        fleet = sorted({u["mfk"] for u in units if u.get("mfk")})
        majority = self._majority([u["mfk"] for u in units if u.get("mfk")])
        assets: list[CryptoAsset] = []
        for u in units:
            assets += self._unit_assets(u, fleet, units, majority)
        for k in inventory:
            assets.append(self._working_key(k, units, reconcile))
            self.coverage.ok("inventory")
        return assets

    def _read_unit(self, name: str, h: dict, tls, inventory: list[dict]) -> dict[str, Any]:
        host, port = str(h["host"]), int(h.get("port", self.opt.get("port", 7000)))
        conn = HostPort(host, port, self.timeout, tls)
        try:
            unit: dict[str, Any] = {"name": name, "host": host, "port": port}
            ident = conn.command("9A", "ID")
            if len(ident) >= 4:
                unit.update(product=ident[1], software=ident[2], serial=ident[3])
            key = conn.command("9A", "KEY")
            unit["mfk"] = key[1].upper() if len(key) > 1 and key[1] else None
            unit["pmfk"] = key[2].upper() if len(key) > 2 and key[2] else None
            try:
                unit["self_test"] = conn.command("9A", "CRYPTO")[1].upper()
            except (AtallaCommandError, IndexError) as exc:
                unit["self_test"] = None
                log.info("[%s] %s: 9A CRYPTO not answered: %s", self.name, name, exc)
            unit["certificate"] = conn.peer_certificate()
            unit["keys"] = {}
            for k in inventory:
                try:
                    actual = conn.command("7E", str(k["akb"]))[0].upper()
                    status = "ok" if check_matches(k.get("check_digits"), actual) else "mismatch"
                    unit["keys"][k["name"]] = {"status": status, "check_digits": actual}
                except AtallaCommandError as exc:
                    unit["keys"][k["name"]] = {"status": "rejected", "error": exc.code}
            return unit
        finally:
            conn.close()

    @staticmethod
    def _majority(mfks: list[str]) -> str | None:
        """The MFK most units hold; None when no single MFK has more units than every other (one against one)."""
        top = Counter(mfks).most_common(2)
        if not top or (len(top) == 2 and top[0][1] == top[1][1]):
            return None
        return top[0][0]

    def _unit_assets(self, u: dict, fleet: list[str], units: list[dict], majority: str | None) -> list[CryptoAsset]:
        out: list[CryptoAsset] = []
        alg, size = self.mfk_alg
        where = f"{u['host']}:{u['port']}"
        ident = {k: u.get(k) for k in ("product", "software", "serial") if u.get(k)}
        # The odd one out is a unit whose MFK is not the majority's; with no majority, every unit is
        odd = len(fleet) > 1 and (majority is None or u.get("mfk") != majority)
        others = sorted({f"{v['name']} ({v['mfk']})" for v in units
                         if odd and v.get("mfk") and v["mfk"] != u.get("mfk")})  # fmt: skip
        mfk_extra = {
            "hsm": u["name"], **ident, "check_digits": u.get("mfk"), "self_test": u.get("self_test"),
            "fleet_mfks": fleet, "fleet_mismatch": others, "fleet_majority_mfk": majority if len(fleet) > 1 else None,
            "expected_check_digits": self.expect,
            "matches_ceremony": None if not self.expect else check_matches(self.expect, u.get("mfk")),
            "pending_mfk": u.get("pmfk"), "algorithm_source": "mfk_algorithm",
        }  # fmt: skip
        serial = u.get("serial") or u["name"]
        if u.get("mfk"):
            out.append(self.asset(
                kind=KIND_KEY, name=f"MFK {u['mfk']} on {u['name']}", native_id=f"{serial}:mfk",
                location=where, algorithm=alg, key_size=size, key_type="secret-key",
                purposes=["wrap", "unwrap"], state=STATE_ACTIVE, hardware_backed=True, exportable=False,
                extra={k: v for k, v in mfk_extra.items() if v not in (None, [], "")},
            ))  # fmt: skip
        if u.get("pmfk"):
            out.append(self.asset(
                kind=KIND_KEY, name=f"Pending MFK {u['pmfk']} on {u['name']}", native_id=f"{serial}:pmfk",
                location=where, algorithm=alg, key_size=size, key_type="secret-key",
                purposes=["wrap", "unwrap"], state=STATE_PRE_ACTIVATION, hardware_backed=True,
                exportable=False, extra={"hsm": u["name"], **ident, "check_digits": u["pmfk"], "pending": True},
            ))  # fmt: skip
        cert = u.get("certificate")
        if cert is not None:
            fields = certificate_fields(cert)
            extra = fields.pop("extra", {})
            extra.update({"hsm": u["name"], "role": "host port server certificate"})
            out.append(self.asset(native_id=f"{serial}:hostport-cert", location=where,
                                  used_by=[{"type": "service", "id": f"atalla host port {u['name']}"}],
                                  extra=extra, **fields))  # fmt: skip
        return out

    def _working_key(self, k: dict, units: list[dict], reconciled: bool) -> CryptoAsset:
        header = akb_header(k["akb"])
        usage, purposes = USAGES.get(header[1:2], (f"usage {header[1:2] or '?'}", []))
        alg = str(k.get("algorithm") or self.opt.get("working_key_algorithm") or "").upper()
        algorithm, size = MFK_ALGORITHMS.get(alg, (ALG_UNKNOWN, None)) if alg else (ALG_3DES, 112)
        per_unit = {u["name"]: u["keys"][k["name"]] for u in units if k["name"] in u.get("keys", {})}
        extra: dict[str, Any] = {
            "akb_header": header, "usage": usage, "check_digits": k.get("check_digits"),
            "algorithm_source": "inventory" if k.get("algorithm") else
                                ("working_key_algorithm" if alg else "assumed: double-length 3DES"),
        }  # fmt: skip
        for f in ("owner", "partner", "ticket", "usage_note"):
            if k.get(f):
                extra[f] = k[f]
        if reconciled:
            extra["reconcile"] = per_unit
            extra["not_reconciled"] = sorted(n for n, r in per_unit.items() if r["status"] != "ok")
        used_by = [{"type": "application", "id": str(k["owner"])}] if k.get("owner") else []
        return self.asset(
            kind=KIND_KEY, name=str(k["name"]), native_id=f"akb:{k['name']}",
            location=f"{self.opt.get('key_inventory')} ({k['name']})", algorithm=algorithm, key_size=size,
            key_type="secret-key", purposes=purposes, used_by=used_by,
            state=STATE_ACTIVE if reconciled and per_unit and not extra["not_reconciled"] else STATE_UNKNOWN,
            hardware_backed=True,  # usable only inside an HSM holding the MFK
            extra=extra,
        )  # fmt: skip
